package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// The signer session cookie is read from the browser and forwarded to the
// signer under the configured name only.
func TestAuthCookieName(t *testing.T) {
	const staging = "cloistr_staging_auth_token"
	for name, tc := range map[string]struct {
		configured string
		sent       map[string]string
		want       int
		forwarded  string
	}{
		"unset reads auth_token":            {"", map[string]string{"auth_token": "good"}, http.StatusOK, "auth_token"},
		"unset ignores the staging name":    {"", map[string]string{staging: "good"}, http.StatusUnauthorized, ""},
		"set reads its own name":            {staging, map[string]string{staging: "good"}, http.StatusOK, staging},
		"set does not fall back":            {staging, map[string]string{"auth_token": "good"}, http.StatusUnauthorized, ""},
		"set ignores auth_token beside it":  {staging, map[string]string{"auth_token": "good", staging: "bad"}, http.StatusUnauthorized, staging},
		"set with empty value, no fallback": {staging, map[string]string{"auth_token": "good", staging: ""}, http.StatusUnauthorized, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var forwarded []*http.Cookie
			signer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				forwarded = r.Cookies()
				if r.Header.Get("Authorization") != "Bearer good" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"pubkey": "pk"})
			}))
			defer signer.Close()

			store := newMockStore()
			nip46, err := auth.NewNIP46Handler("wss://relay.example.com", store, zap.NewNop())
			require.NoError(t, err)
			nip46.WithSignerURL(signer.URL)
			nip46.WithAuthCookieName(tc.configured)
			h := NewHandler(nil, nip46, store, &config.Config{AuthCookieName: tc.configured}, zap.NewNop())

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			for n, v := range tc.sent {
				req.AddCookie(&http.Cookie{Name: n, Value: v})
			}
			w := httptest.NewRecorder()
			h.AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(w, req)

			assert.Equal(t, tc.want, w.Code)
			if tc.forwarded == "" {
				assert.Empty(t, forwarded, "signer must not be called")
				return
			}
			require.Len(t, forwarded, 1)
			assert.Equal(t, tc.forwarded, forwarded[0].Name)
		})
	}
}
