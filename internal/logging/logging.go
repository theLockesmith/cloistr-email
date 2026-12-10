// Package logging builds the service logger and keeps user identities out of it.
package logging

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// hashKey is new in every process. Without a key, a hash of a pubkey or address
// could be matched by hashing known ones. Hashes therefore only compare within
// one run of one pod.
var hashKey = func() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(fmt.Sprintf("no randomness for the log hash key: %v", err))
	}
	return key
}()

// Hash returns a short stand-in for an identifier, so log lines about the same
// one can be matched without showing it. An empty identifier gives "none".
func Hash(s string) string {
	if s == "" {
		return "none"
	}
	mac := hmac.New(sha256.New, hashKey)
	mac.Write([]byte(s))
	return "#" + hex.EncodeToString(mac.Sum(nil)[:5])
}

// sensitive matches, in an encoded log line:
//  1. fields to keep as they are: message IDs look like addresses but name a
//     message, and service_pubkey is Mail's own key;
//  2. string fields that always hold an identity, whatever their format;
//  3. 32-byte hex (pubkeys, session tokens), npubs and nsecs anywhere;
//  4. email addresses anywhere, also URL-encoded.
var sensitive = regexp.MustCompile(
	`"(?:message_id|service_pubkey)": ?"(?:[^"\\]|\\.)*"` +
		`|("(?:pubkey|user_id|user_pubkey|sender_pubkey|header_pubkey|nip05_pubkey|recipient_pubkey|bunker_pubkey|npub|email|from|to|recipient|address|nonce|session_id|token)": ?)"((?:[^"\\]|\\.)*)"` +
		`|(\b[0-9a-fA-F]{64}\b|\b(?:npub|nsec)1[02-9ac-hj-np-z]{20,})` +
		`|([A-Za-z0-9._%+\-]+(?:@|%40)[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,})`)

func scrub(line []byte) []byte {
	var out []byte
	last := 0
	for _, m := range sensitive.FindAllSubmatchIndex(line, -1) {
		out = append(out, line[last:m[0]]...)
		switch {
		case m[2] >= 0: // identity field: keep its name
			out = append(out, line[m[2]:m[3]]...)
			out = append(out, '"')
			out = append(out, Hash(string(line[m[4]:m[5]]))...)
			out = append(out, '"')
		case m[6] >= 0 || m[8] >= 0:
			out = append(out, Hash(string(line[m[0]:m[1]]))...)
		default:
			out = append(out, line[m[0]:m[1]]...)
		}
		last = m[1]
	}
	return append(out, line[last:]...)
}

// scrubber scrubs each line on its way out, so error texts, stack traces and
// log calls added later are covered too. zap writes one whole line at a time.
type scrubber struct{ zapcore.WriteSyncer }

func (s scrubber) Write(p []byte) (int, error) {
	if _, err := s.WriteSyncer.Write(scrub(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// New returns a logger in zap's development format that writes lines at or
// above level ("debug", "info", "warn", "error"). An unknown level means info,
// with a warning.
func New(level string, w io.Writer) *zap.Logger {
	lvl, err := zapcore.ParseLevel(level)
	if err != nil {
		lvl = zapcore.InfoLevel
	}
	core := zapcore.NewCore(
		zapcore.NewConsoleEncoder(zap.NewDevelopmentEncoderConfig()),
		zapcore.Lock(scrubber{zapcore.AddSync(w)}),
		lvl,
	)
	logger := zap.New(core, zap.Development(), zap.AddCaller(), zap.AddStacktrace(zapcore.WarnLevel))
	if err != nil {
		logger.Warn("LOG_LEVEL is not a log level, using info", zap.String("value", level))
	}
	return logger
}
