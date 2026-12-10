package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

const testSecret = "internal-api-secret-value"

var testPubkey = strings.Repeat("ab", 32)

// endedFixture is an endedSessions with a settable clock and signer answer.
type endedFixture struct {
	*endedSessions
	clock  time.Time
	status int
	body   string
	calls  atomic.Int32
	logs   *observer.ObservedLogs
}

func newEndedFixture(t *testing.T) *endedFixture {
	t.Helper()
	f := &endedFixture{clock: time.Unix(1_800_000_000, 0)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/internal/v1/sessions-ended" ||
			r.URL.Query().Get("pubkey") != testPubkey || r.Header.Get("Authorization") != "Bearer "+testSecret {
			t.Errorf("request breaks the contract: %s %s", r.Method, r.URL)
		}
		if f.status == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(f.status)
		_, _ = fmt.Fprint(w, f.body)
	}))
	t.Cleanup(srv.Close)
	core, logs := observer.New(zapcore.DebugLevel)
	f.logs = logs
	f.endedSessions = newEndedSessions(srv.URL+"/", testSecret, zap.New(core))
	f.now = func() time.Time { return f.clock }
	return f
}

func (f *endedFixture) answer(endedBefore string) {
	f.status = http.StatusOK
	f.body = fmt.Sprintf(`{"pubkey":%q,"ended_before":%s}`, testPubkey, endedBefore)
}

func (f *endedFixture) fail(status int, body string) { f.status, f.body = status, body }

func TestHasEndedComparesOriginalSignIn(t *testing.T) {
	at := func(sec int64) time.Time { return time.Unix(sec, 0) }
	for name, tc := range map[string]struct {
		session Session
		ended   string
		want    bool
	}{
		"signed in before the end":         {Session{SignedInAt: at(99), CreatedAt: at(99)}, "100", true},
		"signed in the same second":        {Session{SignedInAt: at(100), CreatedAt: at(100)}, "100", false},
		"signed in after the end":          {Session{SignedInAt: at(101), CreatedAt: at(101)}, "100", false},
		"nothing ended":                    {Session{SignedInAt: at(1), CreatedAt: at(1)}, "null", false},
		"no sign-in time, created before":  {Session{CreatedAt: at(99)}, "100", true},
		"no sign-in time, created after":   {Session{CreatedAt: at(101)}, "100", false},
		"no creation time, signed in late": {Session{SignedInAt: at(101)}, "100", false},
		"no time at all":                   {Session{}, "100", true},
		"no time at all, nothing ended":    {Session{}, "null", false},
		// Older than SignedInAt: its first refresh set that field, after the end.
		"created before, stamped after": {Session{SignedInAt: at(200), CreatedAt: at(50)}, "100", true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEndedFixture(t)
			f.answer(tc.ended)
			tc.session.UserID = strings.ToUpper(testPubkey) // the contract wants lowercase
			assert.Equal(t, tc.want, f.hasEnded(context.Background(), &tc.session))
			now, err := f.hasEndedNow(context.Background(), &tc.session)
			require.NoError(t, err)
			assert.Equal(t, tc.want, now)
		})
	}
}

func TestHasEndedCachesForTwoMinutes(t *testing.T) {
	f := newEndedFixture(t)
	s := &Session{UserID: testPubkey, SignedInAt: time.Unix(50, 0)}
	f.answer("null")
	require.False(t, f.hasEnded(context.Background(), s))

	f.answer("100")
	f.clock = f.clock.Add(2*time.Minute - time.Second)
	assert.False(t, f.hasEnded(context.Background(), s))
	assert.EqualValues(t, 1, f.calls.Load())

	f.clock = f.clock.Add(time.Second)
	assert.True(t, f.hasEnded(context.Background(), s))
	assert.EqualValues(t, 2, f.calls.Load())
}

// No failure may be read as "nothing ended".
func TestFailedLookupKeepsLastAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		level  zapcore.Level
	}{
		"400":              {400, "", zapcore.ErrorLevel},
		"401":              {401, "", zapcore.ErrorLevel},
		"405":              {405, "", zapcore.WarnLevel},
		"503":              {503, "", zapcore.WarnLevel},
		"redirect":         {302, "", zapcore.WarnLevel},
		"error with body":  {503, `{"pubkey":"` + testPubkey + `","ended_before":null}`, zapcore.WarnLevel},
		"not JSON":         {200, "<html>", zapcore.WarnLevel},
		"no ended_before":  {200, `{"pubkey":"` + testPubkey + `"}`, zapcore.WarnLevel},
		"another pubkey":   {200, `{"pubkey":"` + strings.Repeat("cd", 32) + `","ended_before":null}`, zapcore.WarnLevel},
		"ended_before str": {200, `{"pubkey":"` + testPubkey + `","ended_before":"100"}`, zapcore.WarnLevel},
	} {
		t.Run(name, func(t *testing.T) {
			s := &Session{UserID: testPubkey, SignedInAt: time.Unix(50, 0)}

			f := newEndedFixture(t)
			f.answer("100")
			require.True(t, f.hasEnded(context.Background(), s))
			f.fail(tc.status, tc.body)
			f.clock = f.clock.Add(90 * 24 * time.Hour)
			assert.True(t, f.hasEnded(context.Background(), s), "an old answer must still apply")
			_, err := f.hasEndedNow(context.Background(), s)
			assert.Error(t, err)

			require.NotZero(t, f.logs.Len())
			for _, entry := range f.logs.All() {
				assert.Equal(t, tc.level, entry.Level)
				assert.NotContains(t, fmt.Sprint(entry.Message, entry.ContextMap()), testSecret)
			}
		})
	}
}

func TestUnreachableWithNoAnswerAllowsAndWarns(t *testing.T) {
	core, logs := observer.New(zapcore.DebugLevel)
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	e := newEndedSessions(srv.URL, testSecret, zap.New(core))
	s := &Session{UserID: testPubkey, SignedInAt: time.Unix(50, 0)}

	assert.False(t, e.hasEnded(context.Background(), s))
	require.Equal(t, 1, logs.FilterLevelExact(zapcore.WarnLevel).Len())
	assert.NotContains(t, fmt.Sprint(logs.All()[0].ContextMap()), testSecret)
}

// An outage must not cost every request the lookup timeout, and the signer must
// be asked again soon after it returns.
func TestFailedLookupIsRetriedAfterADelay(t *testing.T) {
	f := newEndedFixture(t)
	s := &Session{UserID: testPubkey, SignedInAt: time.Unix(50, 0)}
	f.fail(503, "")
	for i := 0; i < 5; i++ {
		assert.False(t, f.hasEnded(context.Background(), s))
	}
	assert.EqualValues(t, 1, f.calls.Load())

	f.answer("100")
	f.clock = f.clock.Add(endedSessionsRetryDelay)
	assert.True(t, f.hasEnded(context.Background(), s))
}

func TestLookupTimesOutAfterTwoSeconds(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	e := newEndedSessions(srv.URL, testSecret, zap.NewNop())

	start := time.Now()
	_, err := e.hasEndedNow(context.Background(), &Session{UserID: testPubkey})
	require.Error(t, err)
	assert.InDelta(t, 2, time.Since(start).Seconds(), 0.9)
}

// A browser that drops its request must not be recorded as a signer failure.
func TestCancelledRequestStillGetsAnAnswer(t *testing.T) {
	f := newEndedFixture(t)
	f.answer("100")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.True(t, f.hasEnded(ctx, &Session{UserID: testPubkey, SignedInAt: time.Unix(50, 0)}))
	assert.Zero(t, f.logs.Len())
}
