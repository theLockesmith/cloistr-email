package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-common/sessionsended"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/api"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/config"
	"go.uber.org/zap"
)

const askSecret = "0123456789abcdef0123456789abcdef"

// fakeSigner knows one token of its own, and says when sign-ins ended.
type fakeSigner struct {
	sync.Mutex
	pubkey  string // whose token "signer-token" is
	ended   int64  // for everybody; 0: nothing
	deleted bool
	down    bool
	asked   int
}

func (f *fakeSigner) set(change func()) { f.Lock(); defer f.Unlock(); change() }

func (f *fakeSigner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.Lock()
	defer f.Unlock()
	switch {
	case f.down:
		w.WriteHeader(http.StatusServiceUnavailable)
	case r.URL.Path == "/api/v1/users/me" && r.Header.Get("Authorization") == "Bearer signer-token":
		_ = json.NewEncoder(w).Encode(map[string]string{"pubkey": f.pubkey})
	case r.URL.Path == "/internal/v1/sessions-ended" && r.Header.Get("Authorization") == "Bearer "+askSecret:
		f.asked++
		answer := map[string]any{"pubkey": r.URL.Query().Get("pubkey"), "ended_before": nil, "account_deleted": f.deleted, "deleted_at": nil}
		if f.ended != 0 {
			answer["ended_before"] = f.ended
		}
		if f.deleted {
			answer["deleted_at"] = f.ended - 1
		}
		_ = json.NewEncoder(w).Encode(answer)
	default:
		w.WriteHeader(http.StatusUnauthorized)
	}
}

// server is Mail as main builds it, newly started.
func (f *fakeSigner) server(t *testing.T, store *memStore) http.Handler {
	t.Helper()
	s := httptest.NewServer(f)
	t.Cleanup(s.Close)
	ended, err := sessionsended.New(sessionsended.Config{URL: s.URL, Secret: askSecret})
	if err != nil {
		t.Fatal(err)
	}
	nip46 := auth.NewNIP46Handler(store, zap.NewNop())
	nip46.WithSignerURL(s.URL)
	nip46.WithEndedSignIns(ended)
	cfg := &config.Config{}
	h := api.NewHandler(nil, nip46, store, cfg, zap.NewNop())
	return buildRouter(nil, nil, h, api.NewEmailHandler(nil, zap.NewNop()), cfg, zap.NewNop())
}

func code(router http.Handler, method, path, token string) int {
	return call(router, method, path, token, nil).Code
}

func TestSessionsEndWithTheSigners(t *testing.T) {
	for name, deleted := range map[string]bool{"signed out everywhere": false, "account deleted": true} {
		t.Run(name, func(t *testing.T) {
			signer, store := &fakeSigner{}, newMemStore()
			router := signer.server(t, store)
			token := signIn(t, router)
			if c := code(router, "GET", "/api/v1/auth/token-info", token); c != http.StatusOK {
				t.Fatalf("before: %d", c)
			}
			signer.set(func() { signer.ended, signer.deleted = time.Now().Unix()+1, deleted })

			// Another server of Mail, which has not asked yet.
			router = signer.server(t, store)
			for _, r := range sessionRoutes {
				if c := code(router, r[0], r[1], token); c != http.StatusUnauthorized {
					t.Errorf("%s %s: %d, want 401", r[0], r[1], c)
				}
			}
			if len(store.sessions) != 0 {
				t.Errorf("%d sessions still stored", len(store.sessions))
			}
		})
	}
}

func TestASilentSignerSignsNobodyOut(t *testing.T) {
	signer, store := &fakeSigner{down: true}, newMemStore()
	router := signer.server(t, store)
	token := signIn(t, router)
	for range 5 {
		if c := code(router, "GET", "/api/v1/auth/token-info", token); c != http.StatusOK {
			t.Fatalf("%d, want 200", c)
		}
	}
	if c := code(router, "POST", "/api/v1/auth/refresh", token); c != http.StatusOK {
		t.Errorf("renewal: %d, want 200", c)
	}
}

// A renewed session is as old as its sign-in, or renewing would outlive a
// sign-out.
func TestRenewalDoesNotEscapeASignOut(t *testing.T) {
	signer, store := &fakeSigner{}, newMemStore()
	router := signer.server(t, store)
	token := signIn(t, router)
	for k, s := range store.sessions { // signed in an hour ago
		s.SignedInAt, s.CreatedAt = s.SignedInAt.Add(-time.Hour), s.CreatedAt.Add(-time.Hour)
		store.sessions[k] = s
	}
	var next struct{ Token string }
	if w := call(router, "POST", "/api/v1/auth/refresh", token, nil); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &next) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if c := code(router, "GET", "/api/v1/auth/token-info", token); c != http.StatusUnauthorized {
		t.Errorf("the old token: %d, want 401", c)
	}
	signer.set(func() { signer.ended = time.Now().Add(-time.Minute).Unix() })
	if c := code(signer.server(t, store), "GET", "/api/v1/auth/token-info", next.Token); c != http.StatusUnauthorized {
		t.Errorf("renewed after the sign-in that is over: %d, want 401", c)
	}
}

// Mail remembers for two minutes that the signer vouched for a token. A session
// of its own made from that must not look younger than the sign-out in between.
func TestARememberedSignerTokenDoesNotEscapeASignOut(t *testing.T) {
	signer, store := &fakeSigner{pubkey: strings.Repeat("ab", 32)}, newMemStore()
	router := signer.server(t, store)
	if c := code(router, "GET", "/api/v1/auth/token-info", "signer-token"); c != http.StatusOK {
		t.Fatalf("the signer's token: %d", c)
	}
	time.Sleep(1100 * time.Millisecond)
	signer.set(func() { signer.pubkey = ""; signer.ended = time.Now().Unix() }) // the signer refuses the token from now on
	time.Sleep(1100 * time.Millisecond)

	w := call(router, "POST", "/api/v1/auth/refresh", "signer-token", nil) // Mail still remembers it
	if w.Code == http.StatusUnauthorized {
		return
	}
	var own struct{ Token string }
	if err := json.Unmarshal(w.Body.Bytes(), &own); err != nil || own.Token == "" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if c := code(signer.server(t, store), "GET", "/api/v1/auth/token-info", own.Token); c != http.StatusUnauthorized {
		t.Errorf("a session made after the sign-out from a remembered token: %d, want 401", c)
	}
}

// Whoever holds the key may sign in again after all of it.
func TestSigningInAgainWorks(t *testing.T) {
	signer, store := &fakeSigner{}, newMemStore()
	signer.ended, signer.deleted = time.Now().Add(-time.Minute).Unix(), true
	router := signer.server(t, store)
	if c := code(router, "POST", "/api/v1/auth/refresh", signIn(t, router)); c != http.StatusOK {
		t.Errorf("%d, want 200", c)
	}
}
