package storage

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-common/sessionsended"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/auth"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

// Times never go back, an unknown key has none, and old ones are removed.
func TestSessionEnds(t *testing.T) {
	db := freshDB(t)
	if err := migratorThrough(t, db, "019_session_ends").Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1) // the setting is the connection's; in production it is the login's
	if _, err := db.Exec(`SET search_path = email, public`); err != nil {
		t.Fatal(err)
	}
	s, ctx, key := &SessionEnds{db: db, logger: zap.NewNop()}, t.Context(), strings.Repeat("ab", 32)
	is := func(key string, want sessionsended.Record) {
		t.Helper()
		if got, err := s.Load(ctx, key); err != nil || got != want {
			t.Errorf("got %+v, %v, want %+v", got, err, want)
		}
	}
	save := func(key string, r sessionsended.Record) {
		t.Helper()
		if err := s.Save(ctx, key, r); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Unix()
	is(key, sessionsended.Record{})
	save(key, sessionsended.Record{EndedBefore: now, DeletedAt: now - 1})
	save(key, sessionsended.Record{EndedBefore: now - 9}) // another server that knows less
	is(key, sessionsended.Record{EndedBefore: now, DeletedAt: now - 1})
	save(key, sessionsended.Record{EndedBefore: now + 5})
	is(key, sessionsended.Record{EndedBefore: now + 5, DeletedAt: now - 1})

	old := strings.Repeat("cd", 32)
	save(old, sessionsended.Record{EndedBefore: now - 32*86400})
	if err := s.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	is(old, sessionsended.Record{})
	is(key, sessionsended.Record{EndedBefore: now + 5, DeletedAt: now - 1})
}

func TestMigration019AddsOnlySessionEnds(t *testing.T) {
	db, ctx := freshDB(t), context.Background()
	loadFixture(t, db, "testdata/prod_email_schema_20261006.sql")
	if err := migratorThrough(t, db, "018_send_log").Run(ctx); err != nil {
		t.Fatal(err)
	}
	before := schemaObjects(t, db)
	if err := migratorThrough(t, db, "019_session_ends").Run(ctx); err != nil {
		t.Fatal(err)
	}
	loadFixture(t, db, "../../configs/migrations/019_session_ends.sql") // again
	removed, added := schemaDiff(before, schemaObjects(t, db))
	if len(removed) != 0 || len(added) == 0 {
		t.Fatalf("removed %q, added %q", removed, added)
	}
	for _, o := range added {
		if !strings.Contains(o, "session_ends") {
			t.Errorf("019 also added %q", o)
		}
	}
}

// Needs a Redis at TEST_REDIS_URL. In CI it must run, not skip.
func TestRenewSessionIsBothOrNeither(t *testing.T) {
	url := os.Getenv("TEST_REDIS_URL")
	if url == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("TEST_REDIS_URL is not set (CI=true: this test must run here, not skip)")
		}
		t.Skip("TEST_REDIS_URL is not set")
	}
	opt, err := redis.ParseURL(url)
	if err != nil {
		t.Fatal("TEST_REDIS_URL is not a Redis URL")
	}
	client := redis.NewClient(opt)
	t.Cleanup(func() { _ = client.Close() })
	store, ctx := &RedisSessionStore{client: client, logger: zap.NewNop(), ttl: time.Hour}, t.Context()
	first, second := uuid.NewString(), uuid.NewString()
	s := &auth.Session{ID: uuid.NewString(), UserID: "u", Token: first, ExpiresAt: time.Now().Add(time.Minute)}
	if err := store.SaveSession(ctx, s); err != nil {
		t.Fatal(err)
	}
	works := func(token string) bool {
		t.Helper()
		got, err := store.GetSessionByToken(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		return got != nil && got.Token == token
	}

	s.Token = second
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if err := store.RenewSession(gone, s, first); err == nil || !works(first) || works(second) {
		t.Errorf("a failed renewal: %v, old works %v, new works %v", err, works(first), works(second))
	}
	if err := store.RenewSession(ctx, s, first); err != nil || works(first) || !works(second) {
		t.Errorf("a renewal: %v, old works %v, new works %v", err, works(first), works(second))
	}
	if ttl := client.TTL(ctx, sessionTokenPrefix+second).Val(); ttl <= 0 {
		t.Errorf("the new token never expires: %v", ttl)
	}
}
