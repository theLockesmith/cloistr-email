package config

import (
	"strings"
	"testing"
)

// setRequired sets every variable Load requires, so a test can unset one.
func setRequired(t *testing.T) {
	t.Helper()
	for k, v := range map[string]string{
		"DATABASE_URL":        "postgres://u:p@localhost/db",
		"REDIS_URL":           "redis://localhost:6379",
		"MAIL_SIGNER_URL":     "http://signer:7777",
		"SIGNER_INTERNAL_URL": "none",
		"CLOISTR_ME_URL":      "http://me:8080",
	} {
		t.Setenv(k, v)
	}
}

func TestLoadReadsServiceURLs(t *testing.T) {
	setRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SignerURL != "http://signer:7777" || cfg.CloistrMeURL != "http://me:8080" {
		t.Fatalf("unexpected URLs: signer=%q me=%q", cfg.SignerURL, cfg.CloistrMeURL)
	}
}

// An unset service URL must refuse to start, naming the variable, rather
// than fall back to a production address.
func TestLoadRefusesUnsetServiceURL(t *testing.T) {
	for _, key := range []string{"MAIL_SIGNER_URL", "CLOISTR_ME_URL", "SIGNER_INTERNAL_URL"} {
		t.Run(key, func(t *testing.T) {
			setRequired(t)
			t.Setenv(key, "")
			defer func() {
				r := recover()
				if r == nil {
					t.Fatalf("Load succeeded with %s unset", key)
				}
				if msg, _ := r.(string); !strings.Contains(msg, key) {
					t.Fatalf("panic %v does not name %s", r, key)
				}
			}()
			_, _ = Load()
		})
	}
}
