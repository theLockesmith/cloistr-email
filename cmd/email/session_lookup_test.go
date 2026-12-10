package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/api"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// flakyStore is a memStore whose session lookups can be made to fail.
type flakyStore struct {
	*memStore
	down atomic.Bool
}

func (f *flakyStore) GetSessionByToken(ctx context.Context, token string) (*auth.Session, error) {
	if f.down.Load() {
		return nil, errors.New("dial tcp: connection refused")
	}
	return f.memStore.GetSessionByToken(ctx, token)
}

func newFlakyRouter(t *testing.T, signerURL string) (http.Handler, *flakyStore) {
	t.Helper()
	store := &flakyStore{memStore: newMemStore()}
	nip46, err := auth.NewNIP46Handler("wss://relay.example.com", store, zap.NewNop())
	require.NoError(t, err)
	nip46.WithSignerURL(signerURL)
	cfg := &config.Config{}
	h := api.NewHandler(nil, nip46, store, cfg, zap.NewNop())
	return buildRouter(nil, nil, h, api.NewEmailHandler(nil, zap.NewNop()), cfg, zap.NewNop()), store
}

// The ways a session token reaches the server.
var sessionRoutes = [][2]string{
	{"GET", "/api/v1/auth/token-info"},
	{"POST", "/api/v1/auth/refresh"},
	{"POST", "/api/v1/auth/logout"},
	{"GET", "/api/v1/keys/mine"},
	{"GET", "/api/v2/email"},
}

func assertAll(t *testing.T, router http.Handler, token string, want int) {
	t.Helper()
	for _, mp := range sessionRoutes {
		w := call(router, mp[0], mp[1], token, nil)
		assert.Equal(t, want, w.Code, "%s %s", mp[0], mp[1])
		if want == http.StatusServiceUnavailable {
			assert.NotEmpty(t, w.Header().Get("Retry-After"), mp[1])
		}
	}
}

func TestSessionStoreOutageIsNotASignOut(t *testing.T) {
	router, store := newFlakyRouter(t, "")
	token := signIn(t, router)

	store.down.Store(true)
	assertAll(t, router, token, http.StatusServiceUnavailable)

	store.down.Store(false)
	assert.Equal(t, http.StatusOK, call(router, "GET", "/api/v1/auth/token-info", token, nil).Code, "the session must survive")
	assertAll(t, router, strings.Repeat("0", 64), http.StatusUnauthorized)
	assertAll(t, router, "", http.StatusUnauthorized)
}

func TestSignerOutageIsNotASignOut(t *testing.T) {
	const signerToken = "header.payload.signature"
	var answer atomic.Int32
	signer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(answer.Load()))
	}))
	defer signer.Close()
	router, _ := newFlakyRouter(t, signer.URL)

	for status, want := range map[int32]int{
		401: http.StatusUnauthorized, 403: http.StatusUnauthorized, 404: http.StatusUnauthorized,
		429: http.StatusServiceUnavailable, 500: http.StatusServiceUnavailable, 503: http.StatusServiceUnavailable,
		200: http.StatusServiceUnavailable, // no readable pubkey
	} {
		answer.Store(status)
		assertAll(t, router, signerToken, want)
	}

	signer.Close()
	assertAll(t, router, signerToken, http.StatusServiceUnavailable)
	// One of Email's own tokens that is not in the store is gone; no signer can
	// vouch for it, so its outage must not keep a dead session in limbo.
	assertAll(t, router, strings.Repeat("ab", 32), http.StatusUnauthorized)
}
