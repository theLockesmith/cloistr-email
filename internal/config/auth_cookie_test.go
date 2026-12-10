package config

import (
	"strings"
	"testing"
)

func TestLoadAuthCookieName(t *testing.T) {
	for value, want := range map[string]string{
		"":                           "auth_token",
		"cloistr_staging_auth_token": "cloistr_staging_auth_token",
	} {
		t.Run("value="+value, func(t *testing.T) {
			setRequired(t)
			t.Setenv("CLOISTR_AUTH_COOKIE_NAME", value)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.AuthCookieName != want {
				t.Fatalf("AuthCookieName = %q, want %q", cfg.AuthCookieName, want)
			}
		})
	}
}

// main exits on a Load error, so this is what stops the server at startup.
func TestLoadRefusesInvalidAuthCookieName(t *testing.T) {
	for _, value := range []string{" ", "auth token", "auth;token", "auth=token", "auth,token", "auth\ttoken", "\"auth\"", "authé"} {
		t.Run(value, func(t *testing.T) {
			setRequired(t)
			t.Setenv("CLOISTR_AUTH_COOKIE_NAME", value)
			_, err := Load()
			if err == nil {
				t.Fatalf("Load accepted cookie name %q", value)
			}
			if !strings.Contains(err.Error(), "CLOISTR_AUTH_COOKIE_NAME") {
				t.Fatalf("error %q does not name the setting", err)
			}
		})
	}
}
