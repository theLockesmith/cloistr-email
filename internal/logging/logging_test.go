package logging

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
)

var (
	key  = strings.Repeat("ab", 32)
	npub = "npub1" + strings.Repeat("q", 58)
)

func TestLevelIsObeyed(t *testing.T) {
	for level, want := range map[string]string{
		"debug": "debug info warn", "info": "info warn", "warn": "warn", "": "info warn", "INFO": "info warn",
	} {
		var buf bytes.Buffer
		l := New(level, &buf)
		l.Debug("line-debug")
		l.Info("line-info")
		l.Warn("line-warn")
		var got []string
		for _, name := range []string{"debug", "info", "warn"} {
			if strings.Contains(buf.String(), "line-"+name) {
				got = append(got, name)
			}
		}
		assert.Equal(t, want, strings.Join(got, " "), "level %q", level)
	}
}

func TestUnknownLevelWarnsAndUsesInfo(t *testing.T) {
	var buf bytes.Buffer
	l := New("loud", &buf)
	l.Debug("line-debug")
	l.Info("line-info")
	assert.Contains(t, buf.String(), "LOG_LEVEL")
	assert.Contains(t, buf.String(), "line-info")
	assert.NotContains(t, buf.String(), "line-debug")
}

func TestIdentitiesAreHashed(t *testing.T) {
	for name, tc := range map[string]struct {
		field  zap.Field
		secret string
	}{
		"pubkey":            {zap.String("pubkey", key), key},
		"shortened pubkey":  {zap.String("user_pubkey", key[:16]+"..."), key[:16]},
		"key, any field":    {zap.String("whatever", "x "+key+" y"), key},
		"npub":              {zap.String("whatever", npub), npub},
		"sender with name":  {zap.String("from", `"Alice \ Doe" <alice@example.com>`), "Alice"},
		"local address":     {zap.String("recipient", "alice@localhost"), "alice"},
		"address list":      {zap.Strings("to", []string{"alice@example.com", "bob@example.com"}), "@example.com"},
		"address in error":  {zap.Error(errors.New("550 <alice@example.com> unknown")), "alice"},
		"key in URL error":  {zap.Error(errors.New(`Get "http://signer/x?pubkey=` + key + `": timeout`)), key},
		"URL-encoded":       {zap.String("url", "http://me/verify?address=alice%40example.com&x=1"), "alice"},
		"logger.With field": {zap.String("npub", npub[:16]+"..."), npub[:16]},
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			l := New("info", &buf)
			l.Info("msg", tc.field)
			l.With(tc.field).Error("msg")
			assert.NotContains(t, buf.String(), tc.secret)
			assert.GreaterOrEqual(t, strings.Count(buf.String(), "#"), 2)
		})
	}

	var buf bytes.Buffer
	New("info", &buf).Info("hello alice@example.com")
	assert.NotContains(t, buf.String(), "alice")
}

func TestUsefulFieldsStayReadable(t *testing.T) {
	for _, f := range []zap.Field{
		zap.String("message_id", "<0b9c@mail.example.com>"),
		zap.String("service_pubkey", key),
		zap.String("email_id", "6f1c2f0e-58a5-4c8e-9d52-1f2f3a4b5c6d"),
		zap.String("domain", "example.com"),
		zap.String("relay", "wss://relay.example.com"),
	} {
		var buf bytes.Buffer
		New("info", &buf).Info("msg", f)
		assert.Contains(t, buf.String(), `"`+f.String+`"`)
	}
}

func TestHash(t *testing.T) {
	assert.Equal(t, Hash(key), Hash(key))
	assert.NotEqual(t, Hash(key), Hash(npub))
	assert.Equal(t, "none", Hash(""))
	assert.Len(t, Hash(key), 11)
}
