package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/auth"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// mapRedis runs the store's SET, GET and DEL against a map.
type mapRedis map[string]string

func (m mapRedis) DialHook(next redis.DialHook) redis.DialHook { return next }
func (m mapRedis) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (m mapRedis) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(_ context.Context, cmd redis.Cmder) error {
		args := cmd.Args()
		key := fmt.Sprint(args[1])
		fail := func(err error) error { cmd.SetErr(err); return err }
		old, exists := m[key]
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
				m[key] = string(b)
			} else {
				m[key] = fmt.Sprint(args[2])
			}
		case "del":
			delete(m, key)
		default:
			return fail(fmt.Errorf("unexpected command %s", cmd.Name()))
		}
		return nil
	}
}

// failingWrites makes writes fail, counting from 1 while armed.
type failingWrites struct {
	from, to  int  // which writes fail
	replyLost bool // the write happens and only its answer is lost
	writes    int
}

func (f *failingWrites) DialHook(next redis.DialHook) redis.DialHook { return next }
func (f *failingWrites) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (f *failingWrites) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if f.from == 0 || (cmd.Name() != "set" && cmd.Name() != "del") {
			return next(ctx, cmd)
		}
		f.writes++
		if f.writes < f.from || f.writes > f.to {
			return next(ctx, cmd)
		}
		if f.replyLost {
			_ = next(ctx, cmd)
		}
		err := errors.New("connection reset")
		cmd.SetErr(err)
		return err
	}
}

type rotation struct {
	*RedisSessionStore
	fail *failingWrites
	old  *auth.Session
	next *auth.Session
}

// newRotation stores a session and prepares its refreshed version. It uses the
// Redis at TEST_REDIS_URL if set, otherwise a map.
func newRotation(t *testing.T) *rotation {
	t.Helper()
	fail := &failingWrites{}
	opt := &redis.Options{}
	url := os.Getenv("TEST_REDIS_URL")
	if url != "" {
		var err error
		opt, err = redis.ParseURL(url)
		require.NoError(t, err)
	}
	client := redis.NewClient(opt)
	t.Cleanup(func() { _ = client.Close() })
	client.AddHook(fail)
	if url == "" {
		client.AddHook(mapRedis{})
	}
	r := &rotation{
		RedisSessionStore: &RedisSessionStore{client: client, logger: zap.NewNop(), ttl: time.Hour},
		fail:              fail,
		old:               &auth.Session{ID: uuid.NewString(), UserID: "pk", Token: uuid.NewString(), ExpiresAt: time.Now().Add(time.Hour)},
	}
	next := *r.old
	next.Token, next.ExpiresAt = uuid.NewString(), time.Now().Add(24*time.Hour)
	r.next = &next
	require.NoError(t, r.SaveSession(context.Background(), r.old))
	return r
}

func (r *rotation) works(t *testing.T, s *auth.Session) bool {
	t.Helper()
	got, err := r.GetSessionByToken(context.Background(), s.Token)
	require.NoError(t, err)
	return got != nil && got.UserID == "pk"
}

func TestRotateSession(t *testing.T) {
	r := newRotation(t)
	ok, err := r.RotateSession(context.Background(), r.old.Token, r.next)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.True(t, r.works(t, r.next))
	assert.False(t, r.works(t, r.old))

	if os.Getenv("TEST_REDIS_URL") != "" {
		for _, key := range []string{sessionPrefix + r.next.ID, sessionTokenPrefix + r.next.Token} {
			ttl, err := r.client.TTL(context.Background(), key).Result()
			require.NoError(t, err)
			assert.InDelta(t, 24*time.Hour, ttl, float64(time.Minute), "lifetime of %s", key)
		}
	}
}

// Whichever write fails, and however, the caller keeps a token that works.
func TestRotateSessionSurvivesFailureAtEveryStep(t *testing.T) {
	for step := 1; step <= 3; step++ {
		for _, until := range []int{step, 99} { // a blip, or an outage
			for _, replyLost := range []bool{false, true} {
				t.Run(fmt.Sprintf("write %d to %d, reply lost %v", step, until, replyLost), func(t *testing.T) {
					r := newRotation(t)
					*r.fail = failingWrites{from: step, to: until, replyLost: replyLost}
					ok, err := r.RotateSession(context.Background(), r.old.Token, r.next)
					require.GreaterOrEqual(t, r.fail.writes, step, "the failure never happened")
					*r.fail = failingWrites{}

					assert.Equal(t, step < 3, err != nil)
					if err != nil {
						assert.False(t, ok)
						assert.True(t, r.works(t, r.old), "the old token must still work")
					} else {
						assert.True(t, ok)
						assert.True(t, r.works(t, r.next), "the new token must work")
					}
				})
			}
		}
	}
}

func TestRotateSessionDoesNotReviveADeletedOne(t *testing.T) {
	r := newRotation(t)
	require.NoError(t, r.DeleteSession(context.Background(), r.old.ID))
	ok, err := r.RotateSession(context.Background(), r.old.Token, r.next)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.False(t, r.works(t, r.next))
	assert.False(t, r.works(t, r.old))
}
