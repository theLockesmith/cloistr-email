package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// newLoggedHandler returns a handler whose complete log output, debug included,
// goes to the returned buffer.
func newLoggedHandler(t *testing.T) (*Handler, *mockStore, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	logger := zap.New(zapcore.NewCore(
		zapcore.NewConsoleEncoder(zap.NewDevelopmentEncoderConfig()), zapcore.AddSync(&logs), zapcore.DebugLevel))
	store := newMockStore()
	nip46, err := auth.NewNIP46Handler("wss://own.example.com", store, logger)
	require.NoError(t, err)
	return &Handler{sessions: store, auth: nip46, logger: logger}, store, &logs
}

func post(t *testing.T, handler http.HandlerFunc, body any) *httptest.ResponseRecorder {
	t.Helper()
	data, err := json.Marshal(body)
	require.NoError(t, err)
	w := httptest.NewRecorder()
	handler(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(data)))
	return w
}

func TestStartNIP46AuthInput(t *testing.T) {
	pubkey := strings.Repeat("ab", 32)
	for name, tc := range map[string]struct {
		url  string
		want int
	}{
		"good":           {"bunker://" + pubkey + "?relay=wss://relay.example.com&secret=s3cr3t", http.StatusOK},
		"bad escape":     {"bunker://" + pubkey + "?relay=wss://relay.example.com&secret=%zzs3cr3t", http.StatusBadRequest},
		"escape at end":  {"bunker://" + pubkey + "?relay=wss://relay.example.com&secret=s3cr3t%s3", http.StatusBadRequest},
		"semicolon":      {"bunker://" + pubkey + "?relay=wss://relay.example.com;secret=s3cr3t", http.StatusBadRequest},
		"no relay":       {"bunker://" + pubkey + "?secret=s3cr3t", http.StatusBadRequest},
		"short pubkey":   {"bunker://abcd?relay=wss://relay.example.com&secret=s3cr3t", http.StatusBadRequest},
		"no query":       {"bunker://s3cr3t", http.StatusBadRequest},
		"another scheme": {"nostrconnect://" + pubkey + "?secret=s3cr3t", http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			h, _, logs := newLoggedHandler(t)
			w := post(t, h.StartNIP46Auth, StartAuthRequest{BunkerURL: tc.url})
			require.Equal(t, tc.want, w.Code, w.Body.String())
			require.NotEmpty(t, logs.String(), "the test must see the log")
			for _, part := range []string{"s3cr3t", "%zz", "%s3", "bunker://" + pubkey, "relay.example.com"} {
				assert.NotContains(t, logs.String(), part, "log")
			}
			for _, part := range []string{"s3cr3t", "%zz", "%s3"} {
				assert.NotContains(t, w.Body.String(), part, "answer")
			}
		})
	}
}

func TestVerifyNIP46AuthInput(t *testing.T) {
	h, store, logs := newLoggedHandler(t)
	mustSeedChallenge(t, store, "challenge", "id")
	for _, event := range []string{`{"sig":s3cr3t}`, `s3cr3t`, `{"kind":"s3cr3t"}`, `{"content":"s3cr3t"`, `{"content":"s3cr3t"}`} {
		w := post(t, h.VerifyNIP46Auth, VerifyAuthRequest{ChallengeID: "id", SignedEventJSON: event})
		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.NotContains(t, w.Body.String(), "s3cr3t", event)
	}
	assert.NotContains(t, logs.String(), "s3cr3t")
}
