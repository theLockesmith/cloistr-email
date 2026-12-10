package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/auth"
	"github.com/nbd-wtf/go-nostr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

const day = 24 * time.Hour

// jsonStore round-trips sessions through JSON, as the Redis store does, so a
// session field that does not serialize is lost here too.
type jsonStore struct{ *mockStore }

func (j jsonStore) SaveSession(ctx context.Context, s *auth.Session) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	var stored auth.Session
	if err := json.Unmarshal(data, &stored); err != nil {
		return err
	}
	return j.mockStore.SaveSession(ctx, &stored)
}

// seedRaw stores a session given as the JSON Redis would hold.
func seedRaw(t *testing.T, store jsonStore, raw map[string]any) {
	t.Helper()
	data, err := json.Marshal(raw)
	require.NoError(t, err)
	var s auth.Session
	require.NoError(t, json.Unmarshal(data, &s))
	require.NoError(t, store.SaveSession(context.Background(), &s))
}

func newRefreshHandler(t *testing.T) (*Handler, jsonStore) {
	t.Helper()
	store := jsonStore{newMockStore()}
	nip46, err := auth.NewNIP46Handler("wss://relay.example.com", store, zap.NewNop())
	require.NoError(t, err)
	return &Handler{sessions: store, auth: nip46, logger: zap.NewNop()}, store
}

func refresh(h *Handler, token string) (int, string) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.RefreshToken(w, req)
	var resp csRefreshResponse
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	return w.Code, resp.Token
}

// storedSignIn reads signed_in_at from the stored session's JSON.
func storedSignIn(t *testing.T, store jsonStore, token string) time.Time {
	t.Helper()
	s, err := store.GetSessionByToken(context.Background(), token)
	require.NoError(t, err)
	require.NotNil(t, s)
	data, err := json.Marshal(s)
	require.NoError(t, err)
	var fields struct {
		SignedInAt time.Time `json:"signed_in_at"`
	}
	require.NoError(t, json.Unmarshal(data, &fields))
	return fields.SignedInAt
}

func TestRefreshRefusedPast30DaysFromSignIn(t *testing.T) {
	h, store := newRefreshHandler(t)
	now := time.Now()
	for name, tc := range map[string]struct {
		age  time.Duration
		want int
	}{
		"just inside": {30*day - time.Minute, http.StatusOK},
		"just past":   {30*day + time.Minute, http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			seedRaw(t, store, map[string]any{
				"id": name, "user_id": "pk", "token": "tok-" + name,
				"signed_in_at": now.Add(-tc.age),
				"created_at":   now.Add(-tc.age),
				"expires_at":   now.Add(time.Hour),
			})
			code, _ := refresh(h, "tok-"+name)
			assert.Equal(t, tc.want, code)
		})
	}
}

func TestRefreshCarriesSignInTime(t *testing.T) {
	h, store := newRefreshHandler(t)
	signedIn := time.Now().Add(-10 * day).UTC().Truncate(time.Second)
	seedRaw(t, store, map[string]any{
		"id": "carry", "user_id": "pk", "token": "tok-0",
		"signed_in_at": signedIn, "expires_at": time.Now().Add(time.Hour),
	})
	token := "tok-0"
	for i := 0; i < 3; i++ {
		code, next := refresh(h, token)
		require.Equal(t, http.StatusOK, code)
		token = next
		assert.True(t, signedIn.Equal(storedSignIn(t, store, token)), "refresh %d moved the sign-in time", i+1)
	}
}

// A session stored before signed_in_at existed starts its 30 days at its first
// refresh, however old it is, so the deploy signs nobody out.
func TestRefreshStartsClockForExistingSession(t *testing.T) {
	h, store := newRefreshHandler(t)
	seedRaw(t, store, map[string]any{
		"id": "legacy", "user_id": "pk", "token": "tok-legacy",
		"created_at": time.Now().Add(-90 * day), "expires_at": time.Now().Add(time.Hour),
	})
	code, token := refresh(h, "tok-legacy")
	require.Equal(t, http.StatusOK, code)
	started := storedSignIn(t, store, token)
	assert.WithinDuration(t, time.Now(), started, time.Minute)

	code, token = refresh(h, token)
	require.Equal(t, http.StatusOK, code)
	assert.True(t, started.Equal(storedSignIn(t, store, token)), "second refresh restarted the 30 days")
}

// A signer token has no stored Email session, so it arrives with no session ID.
// Each refresh must store its own session: a shared empty ID lets one user's
// token resolve to whichever session was saved under it last.
func TestRefreshOfSignerTokensKeepsUsersApart(t *testing.T) {
	signer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pk := map[string]string{"Bearer signer-a": "pubkey-a", "Bearer signer-b": "pubkey-b"}[r.Header.Get("Authorization")]
		if pk == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"pubkey": pk})
	}))
	defer signer.Close()

	h, _ := newRefreshHandler(t)
	h.auth.WithSignerURL(signer.URL)

	codeA, tokenA := refresh(h, "signer-a")
	codeB, tokenB := refresh(h, "signer-b")
	require.Equal(t, http.StatusOK, codeA)
	require.Equal(t, http.StatusOK, codeB)

	for token, want := range map[string]string{tokenA: "pubkey-a", tokenB: "pubkey-b"} {
		s, err := h.auth.ValidateSession(context.Background(), token)
		if assert.NoError(t, err, "session for %s", want) {
			assert.Equal(t, want, s.UserID)
			assert.NotEmpty(t, s.ID)
		}
	}
}

func TestSignInRecordsSignInTime(t *testing.T) {
	store := jsonStore{newMockStore()}
	h := &Handler{sessions: store, logger: zap.NewNop()}
	mustSeedChallenge(t, store.mockStore, "challenge", "nonce")
	w := doVerifyChallenge(t, h, buildSignedEvent(t, nostr.GeneratePrivateKey(), "challenge", "nonce"))
	require.Equal(t, http.StatusOK, w.Code)
	var resp csAuthResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.WithinDuration(t, time.Now(), storedSignIn(t, store, resp.Token), time.Minute)
}

// Earlier versions saved sessions made from signer tokens under an empty ID.
// Another user's refresh must leave such a session alone until it expires.
func TestRefreshOfSignerTokenKeepsOldSharedRecord(t *testing.T) {
	signer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer signer-c" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"pubkey": "pubkey-c"})
	}))
	defer signer.Close()
	h, store := newRefreshHandler(t)
	h.auth.WithSignerURL(signer.URL)
	seedRaw(t, store, map[string]any{
		"id": "", "user_id": "pubkey-b", "token": "tok-b", "expires_at": time.Now().Add(time.Hour),
	})

	code, _ := refresh(h, "signer-c")
	require.Equal(t, http.StatusOK, code)
	s, err := h.auth.ValidateSession(context.Background(), "tok-b")
	require.NoError(t, err, "another user's refresh signed this one out")
	assert.Equal(t, "pubkey-b", s.UserID)
}

// A stored record without an ID is valid only for the token it names.
func TestRecordWithoutIDNeedsItsOwnToken(t *testing.T) {
	h, store := newRefreshHandler(t)
	for _, user := range []string{"a", "b"} {
		seedRaw(t, store, map[string]any{
			"id": "", "user_id": "pubkey-" + user, "token": "tok-" + user, "expires_at": time.Now().Add(time.Hour),
		})
	}
	_, err := h.auth.ValidateSession(context.Background(), "tok-a")
	assert.Error(t, err)
	code, _ := refresh(h, "tok-a")
	assert.Equal(t, http.StatusUnauthorized, code)

	s, err := h.auth.ValidateSession(context.Background(), "tok-b")
	require.NoError(t, err)
	assert.Equal(t, "pubkey-b", s.UserID)
	code, token := refresh(h, "tok-b")
	require.Equal(t, http.StatusOK, code)
	s, err = h.auth.ValidateSession(context.Background(), token)
	require.NoError(t, err)
	assert.Equal(t, "pubkey-b", s.UserID)
	assert.NotEmpty(t, s.ID)
}
