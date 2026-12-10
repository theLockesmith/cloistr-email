package storage

import (
	"context"
	"net"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/auth"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// The real store must report an unreachable Redis as a failed lookup, not as a
// missing session.
func TestUnreachableRedisIsAFailedLookup(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())

	client := redis.NewClient(&redis.Options{Addr: addr, MaxRetries: -1})
	defer func() { _ = client.Close() }()
	h, err := auth.NewNIP46Handler("wss://relay.example.com", &RedisSessionStore{client: client, logger: zap.NewNop()}, zap.NewNop())
	require.NoError(t, err)

	_, err = h.ValidateSession(context.Background(), "token")
	require.ErrorIs(t, err, auth.ErrSessionLookupFailed)
}
