package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeSigner answers the ended-sessions lookup, and /users/me for "signer-token".
type fakeSigner struct {
	*httptest.Server
	pubkey      string
	endedBefore atomic.Int64 // 0 = null
	down        atomic.Bool
	lookups     atomic.Int32
}

func newFakeSigner(t *testing.T) *fakeSigner {
	t.Helper()
	pubkey, err := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	require.NoError(t, err)
	f := &fakeSigner{pubkey: pubkey}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/users/me" && r.Header.Get("Authorization") == "Bearer signer-token":
			_ = json.NewEncoder(w).Encode(map[string]string{"pubkey": f.pubkey})
		case r.URL.Path == "/internal/v1/sessions-ended" && r.Header.Get("Authorization") == "Bearer secret":
			f.lookups.Add(1)
			if f.down.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			var ended *int64
			if v := f.endedBefore.Load(); v != 0 {
				ended = &v
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"pubkey": r.URL.Query().Get("pubkey"), "ended_before": ended})
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

// request sends token through the auth middleware and returns the status.
func request(h *Handler, token string) int {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(w, req)
	return w.Code
}

func newEndedHandler(t *testing.T) (*Handler, jsonStore, *fakeSigner) {
	t.Helper()
	h, store := newRefreshHandler(t)
	signer := newFakeSigner(t)
	h.auth.WithEndedSessions(signer.URL, "secret")
	return h, store, signer
}

// seedSignedIn stores a session that signed in at the given time.
func seedSignedIn(t *testing.T, store jsonStore, signer *fakeSigner, token string, at time.Time) {
	t.Helper()
	seedRaw(t, store, map[string]any{
		"id": "id-" + token, "user_id": signer.pubkey, "token": token,
		"signed_in_at": at, "created_at": at, "expires_at": time.Now().Add(time.Hour),
	})
}

func TestEndedSessionIsRefused(t *testing.T) {
	h, store, signer := newEndedHandler(t)
	ended := time.Now().Add(-time.Hour)
	signer.endedBefore.Store(ended.Unix())
	seedSignedIn(t, store, signer, "before", ended.Add(-time.Minute))
	seedSignedIn(t, store, signer, "after", ended.Add(time.Minute))

	assert.Equal(t, http.StatusUnauthorized, request(h, "before"))
	assert.Equal(t, http.StatusOK, request(h, "after"))

	s, err := store.GetSession(t.Context(), "id-before")
	require.NoError(t, err)
	assert.Nil(t, s, "an ended session must not stay in the store")
}

// A refreshed session is still the old sign-in, so an end after that sign-in
// and before the refresh ends it.
func TestRefreshedSessionEndsByOriginalSignIn(t *testing.T) {
	h, store, signer := newEndedHandler(t)
	seedSignedIn(t, store, signer, "tok", time.Now().Add(-time.Hour))
	code, token := refresh(h, "tok")
	require.Equal(t, http.StatusOK, code)

	signer.endedBefore.Store(time.Now().Add(-time.Minute).Unix())
	code, _ = refresh(h, token)
	assert.Equal(t, http.StatusUnauthorized, code)
}

func TestRefreshIgnoresTheCachedAnswer(t *testing.T) {
	h, store, signer := newEndedHandler(t)
	seedSignedIn(t, store, signer, "tok", time.Now().Add(-time.Hour))
	require.Equal(t, http.StatusOK, request(h, "tok")) // caches "nothing ended"

	signer.endedBefore.Store(time.Now().Unix())
	code, _ := refresh(h, "tok")
	assert.Equal(t, http.StatusUnauthorized, code)
}

func TestRefreshWhileSignerUnreachable(t *testing.T) {
	h, store, signer := newEndedHandler(t)
	seedSignedIn(t, store, signer, "tok", time.Now().Add(-time.Hour))
	before, err := store.GetSessionByToken(t.Context(), "tok")
	require.NoError(t, err)

	signer.down.Store(true)
	code, _ := refresh(h, "tok")
	assert.Equal(t, http.StatusServiceUnavailable, code)

	assert.Equal(t, http.StatusOK, request(h, "tok"), "the session must stay valid")
	after, err := store.GetSessionByToken(t.Context(), "tok")
	require.NoError(t, err)
	assert.Equal(t, before, after, "the session must not be extended")
}

// Email trusts a signer token for 2 minutes after the signer confirms it. A
// token ended within that time must not become a new Email session.
func TestRefreshOfEndedSignerToken(t *testing.T) {
	h, _, signer := newEndedHandler(t)
	h.auth.WithSignerURL(signer.URL)
	require.Equal(t, http.StatusOK, request(h, "signer-token"))

	time.Sleep(1100 * time.Millisecond) // ended_before is in whole seconds
	signer.endedBefore.Store(time.Now().Unix())
	code, _ := refresh(h, "signer-token")
	assert.Equal(t, http.StatusUnauthorized, code)
}

// A session from before sign-in times existed is stamped at its first refresh.
// If that happened while the check was off, an earlier end still applies.
func TestStampedLegacySessionEndsByCreation(t *testing.T) {
	h, store := newRefreshHandler(t)
	signer := newFakeSigner(t)
	seedRaw(t, store, map[string]any{
		"id": "legacy", "user_id": signer.pubkey, "token": "tok",
		"created_at": time.Now().Add(-48 * time.Hour), "expires_at": time.Now().Add(time.Hour),
	})
	code, token := refresh(h, "tok")
	require.Equal(t, http.StatusOK, code)

	signer.endedBefore.Store(time.Now().Add(-24 * time.Hour).Unix())
	h.auth.WithEndedSessions(signer.URL, "secret")
	assert.Equal(t, http.StatusUnauthorized, request(h, token))
}

func TestSignInAllowedWhileSignerUnreachable(t *testing.T) {
	h, store, signer := newEndedHandler(t)
	signer.down.Store(true)
	mustSeedChallenge(t, store.mockStore, "challenge", "nonce")
	w := doVerifyChallenge(t, h, buildSignedEvent(t, nostr.GeneratePrivateKey(), "challenge", "nonce"))
	require.Equal(t, http.StatusOK, w.Code)
	var resp csAuthResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, http.StatusOK, request(h, resp.Token))
}

func TestEndedCheckOffWhenUnset(t *testing.T) {
	h, store := newRefreshHandler(t)
	signer := newFakeSigner(t)
	signer.endedBefore.Store(time.Now().Unix())
	h.auth.WithEndedSessions("", "")
	seedSignedIn(t, store, signer, "tok", time.Now().Add(-time.Hour))

	assert.Equal(t, http.StatusOK, request(h, "tok"))
	code, _ := refresh(h, "tok")
	assert.Equal(t, http.StatusOK, code)
	assert.Zero(t, signer.lookups.Load())
}
