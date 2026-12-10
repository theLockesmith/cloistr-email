package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

const (
	endedSessionsTimeout  = 2 * time.Second
	endedSessionsCacheTTL = 2 * time.Minute
	// endedSessionsRetryDelay spaces out lookups for a pubkey after a failed
	// one, so a signer outage does not add the timeout to every request.
	endedSessionsRetryDelay = 10 * time.Second
)

// ErrEndedCheckFailed means the signer could not say whether the session has
// ended, so it must not be extended.
var ErrEndedCheckFailed = errors.New("could not check with the signer whether the session has ended")

// endedSessions asks the signer when a user's sessions were last ended, by
// deleting the account or signing out everywhere.
type endedSessions struct {
	baseURL string
	secret  string
	client  *http.Client
	logger  *zap.Logger
	now     func() time.Time

	mu    sync.Mutex
	cache map[string]endedAnswer
}

// endedAnswer is the signer's last answer for a pubkey. It outlives askAgain:
// when the signer is unreachable the last answer still applies.
type endedAnswer struct {
	endedBefore *int64 // unix seconds; nil when nothing ended or never answered
	askAgain    time.Time
}

func newEndedSessions(baseURL, secret string, logger *zap.Logger) *endedSessions {
	return &endedSessions{
		baseURL: strings.TrimRight(baseURL, "/"),
		secret:  secret,
		client: &http.Client{
			Timeout: endedSessionsTimeout,
			// Only a 200 from the signer itself is an answer.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		logger: logger,
		now:    time.Now,
		cache:  make(map[string]endedAnswer),
	}
}

// hasEnded reports whether the session was ended, from an answer up to
// endedSessionsCacheTTL old. If the signer cannot be asked, the last answer
// applies however old it is; with none, the session is allowed.
func (e *endedSessions) hasEnded(ctx context.Context, s *Session) bool {
	pubkey := strings.ToLower(s.UserID)
	e.mu.Lock()
	answer, ok := e.cache[pubkey]
	e.mu.Unlock()
	if !ok || !e.now().Before(answer.askAgain) {
		// On failure ask returns the previous answer, if there was one.
		answer.endedBefore, _ = e.ask(ctx, pubkey)
	}
	return endedBy(s, answer.endedBefore)
}

// hasEndedNow is hasEnded with a fresh answer, or an error if there is none.
func (e *endedSessions) hasEndedNow(ctx context.Context, s *Session) (bool, error) {
	endedBefore, err := e.ask(ctx, strings.ToLower(s.UserID))
	if err != nil {
		return false, err
	}
	return endedBy(s, endedBefore), nil
}

// ask queries the signer and records the outcome. On error it returns the last
// known answer alongside the error.
func (e *endedSessions) ask(ctx context.Context, pubkey string) (*int64, error) {
	// A browser dropping its request must not count as the signer failing.
	endedBefore, status, err := e.fetch(context.WithoutCancel(ctx), pubkey)

	e.mu.Lock()
	defer e.mu.Unlock()
	if err == nil {
		e.cache[pubkey] = endedAnswer{endedBefore: endedBefore, askAgain: e.now().Add(endedSessionsCacheTTL)}
		return endedBefore, nil
	}

	last := e.cache[pubkey]
	last.askAgain = e.now().Add(endedSessionsRetryDelay)
	e.cache[pubkey] = last

	log := e.logger.Warn
	if status == http.StatusBadRequest || status == http.StatusUnauthorized {
		log = e.logger.Error // our request or secret is wrong; it will not recover by itself
	}
	log("signer ended-sessions lookup failed", zap.Int("status", status), zap.Error(err))
	return last.endedBefore, err
}

func (e *endedSessions) fetch(ctx context.Context, pubkey string) (endedBefore *int64, status int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		e.baseURL+"/internal/v1/sessions-ended?pubkey="+url.QueryEscape(pubkey), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+e.secret)

	resp, err := e.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("signer answered %d", resp.StatusCode)
	}

	// RawMessage tells an explicit null (nothing ended) from a missing field,
	// which is not an answer.
	var body struct {
		Pubkey      string          `json:"pubkey"`
		EndedBefore json.RawMessage `json:"ended_before"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("unreadable signer answer: %w", err)
	}
	if body.Pubkey != pubkey || body.EndedBefore == nil {
		return nil, resp.StatusCode, errors.New("signer answer is for another pubkey or lacks ended_before")
	}
	if err := json.Unmarshal(body.EndedBefore, &endedBefore); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("unreadable ended_before: %w", err)
	}
	return endedBefore, resp.StatusCode, nil
}

// endedBy reports whether the session began before endedBefore. A session with
// no time at all counts as older than any end.
func endedBy(s *Session, endedBefore *int64) bool {
	if endedBefore == nil {
		return false
	}
	// CreatedAt survives refreshes too, and is the earlier of the two on a
	// session older than SignedInAt, whose SignedInAt is its first refresh.
	start := s.SignedInAt
	if start.IsZero() || (!s.CreatedAt.IsZero() && s.CreatedAt.Before(start)) {
		start = s.CreatedAt
	}
	return start.Unix() < *endedBefore
}
