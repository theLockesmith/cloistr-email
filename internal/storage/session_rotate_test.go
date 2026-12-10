package storage

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/auth"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// mapRedis runs the store's SET, GET and DEL against a map. Writes fail from
// number failFrom on (1 = the first); 0 means never.
type mapRedis struct {
	data     map[string]string
	writes   int
	failFrom int
}

func (m *mapRedis) DialHook(next redis.DialHook) redis.DialHook { return next }
func (m *mapRedis) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (m *mapRedis) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(_ context.Context, cmd redis.Cmder) error {
		args := cmd.Args()
		key := fmt.Sprint(args[1])
		fail := func(err error) error { cmd.SetErr(err); return err }
		if cmd.Name() != "get" {
			m.writes++
			if m.failFrom > 0 && m.writes >= m.failFrom {
				return fail(errors.New("connection reset"))
			}
		}
		old, exists := m.data[key]
		switch cmd.Name() {
		case "get":
			if !exists {
				return fail(redis.Nil)
			}
			cmd.(*redis.StringCmd).SetVal(old)
		case "set":
			for _, a := range args[3:] {
				if fmt.Sprint(a) == "XX" && !exists {
					return fail(redis.Nil)
				}
			}
			if b, ok := args[2].([]byte); ok {
				m.data[key] = string(b)
			} else {
				m.data[key] = fmt.Sprint(args[2])
			}
		case "del":
			delete(m.data, key)
		default:
			return fail(fmt.Errorf("unexpected command %s", cmd.Name()))
		}
		return nil
	}
}

func rotateFixture(t *testing.T) (*RedisSessionStore, *mapRedis, *auth.Session) {
	t.Helper()
	m := &mapRedis{data: map[string]string{}}
	client := redis.NewClient(&redis.Options{})
	t.Cleanup(func() { _ = client.Close() })
	client.AddHook(m)
	s := &RedisSessionStore{client: client, logger: zap.NewNop(), ttl: time.Hour}
	require.NoError(t, s.SaveSession(context.Background(), &auth.Session{ID: "id", UserID: "pk", Token: "old", ExpiresAt: time.Now().Add(time.Hour)}))
	m.writes = 0
	return s, m, &auth.Session{ID: "id", UserID: "pk", Token: "new", ExpiresAt: time.Now().Add(24 * time.Hour)}
}

func works(t *testing.T, s *RedisSessionStore, token string) bool {
	t.Helper()
	got, err := s.GetSessionByToken(context.Background(), token)
	require.NoError(t, err)
	return got != nil && got.UserID == "pk"
}

func TestRotateSession(t *testing.T) {
	s, _, next := rotateFixture(t)
	ok, err := s.RotateSession(context.Background(), "old", next)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.True(t, works(t, s, "new"))
	assert.False(t, works(t, s, "old"))
}

// Whichever write Redis fails at, the caller is left with a token that works.
func TestRotateSessionSurvivesFailureAtEveryStep(t *testing.T) {
	for step := 1; step <= 3; step++ {
		s, m, next := rotateFixture(t)
		m.failFrom = step
		ok, err := s.RotateSession(context.Background(), "old", next)
		m.failFrom = 0
		if err != nil {
			assert.False(t, ok)
			assert.True(t, works(t, s, "old"), "failed at write %d and lost the session", step)
		} else {
			assert.True(t, ok && works(t, s, "new"), "write %d", step)
		}
	}
}

func TestRotateSessionDoesNotReviveADeletedOne(t *testing.T) {
	s, _, next := rotateFixture(t)
	require.NoError(t, s.DeleteSession(context.Background(), "id"))
	ok, err := s.RotateSession(context.Background(), "old", next)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.False(t, works(t, s, "new"))
	assert.False(t, works(t, s, "old"))
}
