package storage

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/logging"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// noRedis answers every command with success without a server.
type noRedis struct{}

func (noRedis) DialHook(next redis.DialHook) redis.DialHook { return next }
func (noRedis) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(context.Context, redis.Cmder) error { return nil }
}
func (noRedis) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func TestSessionSaveLogsOneInfoLineWithoutIdentity(t *testing.T) {
	client := redis.NewClient(&redis.Options{})
	defer func() { _ = client.Close() }()
	client.AddHook(noRedis{})
	for _, id := range []string{"6f1c2f0e-58a5-4c8e-9d52-1f2f3a4b5c6d", ""} {
		var buf bytes.Buffer
		s := &RedisSessionStore{client: client, logger: logging.New("info", &buf), ttl: time.Hour}
		session := &auth.Session{
			ID: id, UserID: strings.Repeat("ab", 32), Email: "alice@example.com",
			Token: strings.Repeat("cd", 32), ExpiresAt: time.Now().Add(time.Hour),
		}
		require.NoError(t, s.SaveSession(context.Background(), session))

		out := buf.String()
		assert.Equal(t, 1, strings.Count(out, "\n"), out)
		assert.Contains(t, out, `"session": "`+logging.Hash(id)+`"`)
		assert.Contains(t, out, `"user": "`+logging.Hash(session.UserID)+`"`)
		for _, secret := range []string{session.UserID, session.Email, session.Token, "6f1c2f0e"} {
			assert.NotContains(t, out, secret)
		}
	}
}
