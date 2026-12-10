package config

import (
	"strings"
	"testing"
)

func TestLoadSignerInternalSettings(t *testing.T) {
	const goodURL, secret = "http://signer:7778", "internal-api-secret-value"
	for name, tc := range map[string]struct {
		url, secret string
		wantErr     string // the setting the error must start with
	}{
		"neither":        {"", "", ""},
		"both":           {goodURL, secret, ""},
		"missing secret": {goodURL, "", "SIGNER_INTERNAL_API_SECRET is not set"},
		"missing URL":    {"", secret, "SIGNER_INTERNAL_URL is not set"},
		"no scheme":      {"signer:7778", secret, "SIGNER_INTERNAL_URL is not"},
		"unparseable":    {"http://u:hunter2@signer:port", secret, "SIGNER_INTERNAL_URL is not"},
	} {
		t.Run(name, func(t *testing.T) {
			setRequired(t)
			t.Setenv("SIGNER_INTERNAL_URL", tc.url)
			t.Setenv("SIGNER_INTERNAL_API_SECRET", tc.secret)
			cfg, err := Load()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				if cfg.SignerInternalURL != tc.url || cfg.SignerInternalAPISecret != tc.secret {
					t.Fatal("settings not loaded as given")
				}
				return
			}
			if err == nil || !strings.HasPrefix(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want prefix %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "hunter2") {
				t.Fatalf("error leaks a value: %v", err)
			}
		})
	}
}
