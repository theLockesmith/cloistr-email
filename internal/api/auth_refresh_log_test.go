package api

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRefreshLogsOneInfoLineWithoutIdentity(t *testing.T) {
	h, store := newRefreshHandler(t)
	signer := newFakeSigner(t)
	h.auth.WithSignerURL(signer.URL)
	seedSignedIn(t, store, signer, "stored-token", time.Now().Add(-time.Hour))

	for token, fromSigner := range map[string]string{"stored-token": "false", "signer-token": "true"} {
		var buf bytes.Buffer
		h.logger = logging.New("info", &buf)
		code, newToken := refresh(h, token)
		require.Equal(t, http.StatusOK, code)

		out := buf.String()
		assert.Equal(t, 1, strings.Count(out, "\n"), out)
		assert.Contains(t, out, "Session refreshed")
		assert.Contains(t, out, `"from_signer_token": `+fromSigner)
		assert.Contains(t, out, logging.Hash(signer.pubkey))
		for _, secret := range []string{signer.pubkey, token, newToken, "id-stored-token"} {
			assert.NotContains(t, out, secret)
		}
	}
}
