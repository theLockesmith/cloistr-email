package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/api"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/config"
	"github.com/gorilla/mux"
	"github.com/nbd-wtf/go-nostr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// memStore is an in-memory auth.SessionStore. Methods it does not define panic.
type memStore struct {
	auth.SessionStore
	mu         sync.Mutex
	sessions   map[string]auth.Session // by token
	challenges map[string]auth.ChallengeData
	deletes    int
}

func newMemStore() *memStore {
	return &memStore{sessions: map[string]auth.Session{}, challenges: map[string]auth.ChallengeData{}}
}

func (m *memStore) SaveSession(_ context.Context, s *auth.Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.Token] = *s
	return nil
}

func (m *memStore) GetSessionByToken(_ context.Context, token string) (*auth.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[token]; ok {
		return &s, nil
	}
	return nil, nil
}

func (m *memStore) GetSession(_ context.Context, id string) (*auth.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		if s.ID == id {
			return &s, nil
		}
	}
	return nil, nil
}

func (m *memStore) DeleteSession(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deletes++
	for token, s := range m.sessions {
		if s.ID == id {
			delete(m.sessions, token)
		}
	}
	return nil
}

func (m *memStore) RenewSession(_ context.Context, s *auth.Session, oldToken string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, oldToken)
	m.sessions[s.Token] = *s
	return nil
}

func (m *memStore) SetNIP46Challenge(_ context.Context, id string, d *auth.ChallengeData, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.challenges[id] = *d
	return nil
}

func (m *memStore) ConsumeNIP46Challenge(_ context.Context, id string) (*auth.ChallengeData, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.challenges[id]
	if !ok {
		return nil, nil
	}
	delete(m.challenges, id)
	return &d, nil
}

func (m *memStore) DeleteNIP46Challenge(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.challenges, id)
	return nil
}

const internalSecret = "internal"

// newAuthRouter is the router main uses, with working auth and no database.
func newAuthRouter(t *testing.T, signerURL string) (*mux.Router, *memStore) {
	t.Helper()
	store := newMemStore()
	nip46 := auth.NewNIP46Handler(store, zap.NewNop())
	nip46.WithSignerURL(signerURL)
	cfg := &config.Config{InternalAPISecret: internalSecret}
	h := api.NewHandler(nil, nip46, store, cfg, zap.NewNop())
	return buildRouter(nil, nil, h, api.NewEmailHandler(nil, zap.NewNop()), cfg, zap.NewNop()), store
}

func call(router http.Handler, method, path, token string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

// signIn signs in through the routes the page uses and returns the token.
func signIn(t *testing.T, router http.Handler) string {
	t.Helper()
	var ch struct{ Challenge, Nonce string }
	require.NoError(t, json.Unmarshal(call(router, "GET", "/api/v1/auth/challenge", "", nil).Body.Bytes(), &ch))
	content, err := json.Marshal(map[string]string{"challenge": ch.Challenge, "nonce": ch.Nonce})
	require.NoError(t, err)
	ev := nostr.Event{Kind: 27235, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"challenge", ch.Challenge}}, Content: string(content)}
	require.NoError(t, ev.Sign(nostr.GeneratePrivateKey()))
	body, err := json.Marshal(map[string]any{"signedEvent": ev})
	require.NoError(t, err)
	w := call(router, "POST", "/api/v1/auth/verify", "", body)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.Token)
	return resp.Token
}

func TestSessionLifecycleThroughRouter(t *testing.T) {
	router, _ := newAuthRouter(t, "")
	token, other := signIn(t, router), signIn(t, router)
	require.Equal(t, http.StatusOK, call(router, "GET", "/api/v1/auth/token-info", token, nil).Code)

	assert.Equal(t, http.StatusOK, call(router, "POST", "/api/v1/auth/logout", token, nil).Code)
	for _, mp := range [][2]string{
		{"GET", "/api/v1/auth/token-info"}, {"POST", "/api/v1/auth/refresh"}, {"GET", "/api/v1/keys/mine"},
	} {
		assert.Equal(t, http.StatusUnauthorized, call(router, mp[0], mp[1], token, nil).Code, mp[1])
	}
	assert.Equal(t, http.StatusOK, call(router, "GET", "/api/v1/auth/token-info", other, nil).Code)
}

func TestSignerTokenLifecycleThroughRouter(t *testing.T) {
	var live atomic.Bool
	live.Store(true)
	signer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !live.Load() || r.Header.Get("Authorization") != "Bearer signer-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"pubkey":"pk"}`))
	}))
	defer signer.Close()
	router, store := newAuthRouter(t, signer.URL)

	require.Equal(t, http.StatusOK, call(router, "GET", "/api/v1/auth/token-info", "signer-token", nil).Code)
	assert.Equal(t, http.StatusOK, call(router, "POST", "/api/v1/auth/logout", "signer-token", nil).Code)
	assert.Zero(t, store.deletes, "a signer token has no stored session")

	// The signer decides, and is asked again at once.
	live.Store(false)
	assert.Equal(t, http.StatusUnauthorized, call(router, "GET", "/api/v1/auth/token-info", "signer-token", nil).Code)
}

// publicRoutes work without a session. Any other route must refuse without one
// and accept a valid one.
var publicRoutes = map[string]bool{
	"GET /health":                true,
	"GET /ready":                 true,
	"GET /api/v1/auth/challenge": true,
	"POST /api/v1/auth/verify":   true,
	"GET /api/v1/relays/prefs":   true,
}

func TestEveryRouteChecksItsCaller(t *testing.T) {
	router, _ := newAuthRouter(t, "")
	vars := regexp.MustCompile(`\{[^}]+\}`)
	internal := regexp.MustCompile(`^/internal/`)
	checked := 0
	require.NoError(t, router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		path, err := route.GetPathTemplate()
		methods, mErr := route.GetMethods()
		if err != nil || mErr != nil {
			return nil // a prefix, not an endpoint
		}
		for _, method := range methods {
			name := method + " " + path
			if publicRoutes[name] {
				continue
			}
			checked++
			url := vars.ReplaceAllString(path, "0b6f3c1e-1111-4222-8333-944455556666")
			assert.Equal(t, http.StatusUnauthorized, status(router, method, url, ""), "%s without a session", name)
			assert.Equal(t, http.StatusUnauthorized, status(router, method, url, "unknown"), "%s with an unknown token", name)

			user := signIn(t, router)
			if internal.MatchString(path) {
				assert.Equal(t, http.StatusUnauthorized, status(router, method, url, user), "%s with a user's session", name)
				user = internalSecret
			}
			assert.NotEqual(t, http.StatusUnauthorized, status(router, method, url, user), "%s with valid credentials", name)
		}
		return nil
	}))
	assert.Greater(t, checked, 30)
}

// status returns the response code, or 500 when the handler got past its auth
// check and panicked for want of a database.
func status(router http.Handler, method, url, token string) (code int) {
	defer func() {
		if recover() != nil {
			code = http.StatusInternalServerError
		}
	}()
	return call(router, method, url, token, nil).Code
}

// A session comes from /auth/verify alone.
func TestNoOtherWayToSignIn(t *testing.T) {
	router, _ := newAuthRouter(t, "")
	for _, path := range []string{"/api/v1/auth/nip46/verify", "/api/v1/auth/nip46/challenge"} {
		require.Equal(t, http.StatusNotFound, call(router, "POST", path, "", []byte(`{}`)).Code, path)
	}
}

// A signature made for another site or request does not sign in here.
func TestSignInIsForThisAddress(t *testing.T) {
	router, _ := newAuthRouter(t, "")
	const own = "https://example.com/api/v1/auth/verify" // httptest's host
	for name, tc := range map[string]struct {
		tags nostr.Tags
		want int
	}{
		"ours":                                {nostr.Tags{{"u", own}, {"method", "POST"}}, http.StatusOK},
		"another site":                        {nostr.Tags{{"u", "https://evil.example/api/v1/auth/verify"}, {"method", "POST"}}, http.StatusUnauthorized},
		"another path":                        {nostr.Tags{{"u", "https://example.com/api/v2/email"}, {"method", "POST"}}, http.StatusUnauthorized},
		"another method":                      {nostr.Tags{{"u", own}, {"method", "GET"}}, http.StatusUnauthorized},
		"not an address":                      {nostr.Tags{{"u", "::"}}, http.StatusUnauthorized},
		"neither, as @cloistr/ui signs today": {nil, http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			var ch struct{ Challenge, Nonce string }
			require.NoError(t, json.Unmarshal(call(router, "GET", "/api/v1/auth/challenge", "", nil).Body.Bytes(), &ch))
			content, err := json.Marshal(map[string]string{"challenge": ch.Challenge, "nonce": ch.Nonce})
			require.NoError(t, err)
			ev := nostr.Event{Kind: 27235, CreatedAt: nostr.Now(), Tags: append(nostr.Tags{{"challenge", ch.Challenge}}, tc.tags...), Content: string(content)}
			require.NoError(t, ev.Sign(nostr.GeneratePrivateKey()))
			body, err := json.Marshal(map[string]any{"signedEvent": ev})
			require.NoError(t, err)
			w := call(router, "POST", "/api/v1/auth/verify", "", body)
			require.Equal(t, tc.want, w.Code, w.Body.String())
		})
	}
}
