package auth

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-common/sessionsended"
	"go.uber.org/zap"
)

// signerSessionEntry caches a signer-session token → pubkey resolution.
type signerSessionEntry struct {
	pubkey  string
	expires time.Time
	askedAt time.Time // when the signer vouched for it
}

// NIP46Handler checks sessions: Mail's own, and those of the Cloistr signer. It
// holds no connection to anybody's signer and no key.
type NIP46Handler struct {
	sessionStore SessionStore
	logger       *zap.Logger

	// Unified-auth: validate tokens against the Cloistr signer service.
	// Empty signerURL disables the fallback branch entirely.
	signerURL    string
	httpClient   *http.Client
	sessionMu    sync.RWMutex
	sessionCache map[string]signerSessionEntry

	ended EndedSignIns // nil: nobody to ask
}

// EndedSignIns says whether a sign-in is over at the signer: signed out
// everywhere, password changed, account recovered or deleted since. Satisfied
// by *sessionsended.Client.
type EndedSignIns interface {
	Check(ctx context.Context, pubkey string, signedInAt time.Time) (sessionsended.Result, error)
	CheckFresh(ctx context.Context, pubkey string, signedInAt time.Time) (sessionsended.Result, error)
}

// WithEndedSignIns makes sessions end with the signer's. Call it before the
// handler is used.
func (h *NIP46Handler) WithEndedSignIns(e EndedSignIns) { h.ended = e }

// SessionStore interface for managing sessions
type SessionStore interface {
	SaveSession(ctx context.Context, session *Session) error
	GetSession(ctx context.Context, sessionID string) (*Session, error)
	GetSessionByToken(ctx context.Context, token string) (*Session, error)
	DeleteSession(ctx context.Context, sessionID string) error
	// RenewSession stores a session under its new token and drops the old one,
	// both or neither.
	RenewSession(ctx context.Context, session *Session, oldToken string) error
	SetNIP46Challenge(ctx context.Context, challengeID string, data *ChallengeData, ttl time.Duration) error
	GetNIP46Challenge(ctx context.Context, challengeID string) (*ChallengeData, error)
	DeleteNIP46Challenge(ctx context.Context, challengeID string) error
	// ConsumeNIP46Challenge atomically fetches AND deletes a challenge (Redis
	// GETDEL): the data is returned to exactly one caller, concurrent callers
	// get nil. Use as the one-time-use gate so a captured/replayed signed
	// challenge cannot mint more than one session (TOCTOU-free).
	ConsumeNIP46Challenge(ctx context.Context, challengeID string) (*ChallengeData, error)
}

// ErrSessionLookupFailed means the session store or the signer gave no answer,
// so the session may well be valid: it must not be treated as signed out.
var ErrSessionLookupFailed = errors.New("session lookup failed")

// MaxSessionAge is how long after signing in a session may still be refreshed.
// It matches the lifetime of the signer's own token.
const MaxSessionAge = 30 * 24 * time.Hour

// Session represents an authenticated session
type Session struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"` // Nostr pubkey (hex)
	Email     string    `json:"email"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
	// SignedInAt is when the user signed in. Refreshing carries it over
	// unchanged. Zero on sessions stored before the field existed.
	SignedInAt time.Time `json:"signed_in_at"`
}

// ChallengeData stores challenge information for verification
type ChallengeData struct {
	Challenge        string `json:"challenge"`
	BunkerPubkey     string `json:"bunker_pubkey"`
	RelayURL         string `json:"relay_url"`
	ClientPrivateKey string `json:"client_private_key"`
	CreatedAt        int64  `json:"created_at"`
}

// NewNIP46Handler creates a handler over the given session store.
func NewNIP46Handler(sessionStore SessionStore, logger *zap.Logger) *NIP46Handler {
	return &NIP46Handler{
		sessionStore: sessionStore,
		logger:       logger,
		httpClient:   &http.Client{Timeout: 5 * time.Second},
		sessionCache: make(map[string]signerSessionEntry),
	}
}

// WithSignerURL configures the handler to fall back to the Cloistr signer
// service when a Redis session lookup misses.  Must be called before the
// handler is used; it is safe to call from main after construction.
// Setting an empty string disables the fallback (default behaviour).
func (h *NIP46Handler) WithSignerURL(signerURL string) {
	h.signerURL = signerURL
}

// ValidateSession validates a session token for reading: a sign-in that is over
// at the signer is noticed within two minutes.
func (h *NIP46Handler) ValidateSession(ctx context.Context, token string) (*Session, error) {
	return h.validate(ctx, token, false)
}

// ValidateSessionFresh is ValidateSession before a write, a send or a renewal:
// within 30 seconds.
func (h *NIP46Handler) ValidateSessionFresh(ctx context.Context, token string) (*Session, error) {
	return h.validate(ctx, token, true)
}

func (h *NIP46Handler) validate(ctx context.Context, token string, fresh bool) (*Session, error) {
	session, err := h.findSession(ctx, token)
	if err != nil || h.ended == nil {
		return session, err
	}
	check := h.ended.Check
	if fresh {
		check = h.ended.CheckFresh
	}
	signedInAt := session.SignedInAt
	if signedInAt.IsZero() { // stored before the field existed
		signedInAt = session.CreatedAt
	}
	// When the signer cannot tell, the session goes on: the client logs why.
	r, _ := check(ctx, strings.ToLower(session.UserID), signedInAt)
	if r.State != sessionsended.Ended && r.State != sessionsended.Gone {
		return session, nil
	}
	if err := h.Logout(context.WithoutCancel(ctx), session); err != nil {
		h.logger.Warn("An ended session is refused but still stored", zap.Error(err))
	}
	return nil, fmt.Errorf("the sign-in is over at the signer")
}

// findSession looks a token up, here or at the signer.
//
// Primary path: Redis lookup (NIP-46 bunker and NIP-07 client-side sessions).
// Fallback path: when the Redis lookup misses AND signerURL is configured,
// the token is validated against the Cloistr signer /api/v1/users/me endpoint.
// A transient in-memory-cached Session is returned; it is never persisted to
// Redis so the existing write paths are untouched.
func (h *NIP46Handler) findSession(ctx context.Context, token string) (*Session, error) {
	h.logger.Debug("Validating session token")

	session, err := h.sessionStore.GetSessionByToken(ctx, token)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSessionLookupFailed, err)
	}
	if session != nil && session.ID == "" && session.Token != token {
		session = nil // a record without an ID belongs only to the token it names
	}
	if session == nil {
		// Redis miss — try the signer fallback if configured.
		s, err := h.validateSignerSession(ctx, token)
		if s != nil {
			return s, nil
		}
		// A token of our own that is not in the store is gone, whatever the
		// state of the signer.
		if err != nil && !isOwnToken(token) {
			return nil, err
		}
		return nil, fmt.Errorf("invalid session token")
	}

	// Check expiration
	if time.Now().After(session.ExpiresAt) {
		// Clean up expired session
		_ = h.sessionStore.DeleteSession(ctx, session.ID)
		return nil, fmt.Errorf("session expired")
	}

	return session, nil
}

// validateSignerSession forwards the token to the Cloistr signer service and,
// on success, returns a transient Session (not stored in Redis).  Results are
// cached in-memory for 2 minutes to avoid hammering the signer on every request.
// Returns nil when signerURL is empty or the signer rejects the token, and
// ErrSessionLookupFailed when the signer gives no usable answer.
func (h *NIP46Handler) validateSignerSession(ctx context.Context, token string) (*Session, error) {
	if h.signerURL == "" || token == "" {
		return nil, nil
	}

	cacheKey := token

	// Fast path: in-memory cache hit.
	h.sessionMu.RLock()
	if e, ok := h.sessionCache[cacheKey]; ok && time.Now().Before(e.expires) {
		h.sessionMu.RUnlock()
		return &Session{
			UserID:     e.pubkey,
			Token:      token,
			ExpiresAt:  e.expires,
			CreatedAt:  e.askedAt,
			SignedInAt: e.askedAt,
		}, nil
	}
	h.sessionMu.RUnlock()

	// The signer vouches for the token at this moment, not later: what ends after
	// it also ends a session of ours that is made from this answer.
	askedAt := time.Now()

	// Call GET <signerURL>/api/v1/users/me with the token forwarded as both
	// an auth_token cookie and an Authorization: Bearer header.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.signerURL+"/api/v1/users/me", nil)
	if err != nil {
		h.logger.Warn("signer session: failed to build request", zap.Error(err))
		return nil, ErrSessionLookupFailed
	}
	req.AddCookie(&http.Cookie{Name: "auth_token", Value: token})
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := h.httpClient.Do(req)
	if err != nil {
		h.logger.Warn("signer session: request failed", zap.Error(err))
		return nil, ErrSessionLookupFailed
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		return nil, nil
	default:
		h.logger.Warn("signer session: unexpected answer", zap.Int("status", resp.StatusCode))
		return nil, ErrSessionLookupFailed
	}

	var body struct {
		Pubkey string `json:"pubkey"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.Pubkey == "" {
		h.logger.Warn("signer session: invalid response body", zap.Error(err))
		return nil, ErrSessionLookupFailed
	}

	now := time.Now()
	expiry := now.Add(15 * time.Minute)

	// Populate in-memory cache.
	h.sessionMu.Lock()
	h.sessionCache[cacheKey] = signerSessionEntry{pubkey: body.Pubkey, askedAt: askedAt, expires: now.Add(2 * time.Minute)}
	h.sessionMu.Unlock()

	h.logger.Debug("signer session validated", zap.String("pubkey", body.Pubkey[:min(16, len(body.Pubkey))]+"..."))

	return &Session{
		UserID:     body.Pubkey,
		Token:      token,
		ExpiresAt:  expiry,
		CreatedAt:  askedAt,
		SignedInAt: askedAt,
	}, nil
}

// isOwnToken reports whether token has the form of the tokens Mail issues. The
// signer's are JWTs.
func isOwnToken(token string) bool {
	b, err := hex.DecodeString(token)
	return err == nil && len(b) == 32
}

// min returns the smaller of a and b (Go 1.21+ has this built-in; kept local
// for compatibility with Go 1.20 and earlier toolchains that may be in CI).
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Logout invalidates a session.
//
// A signer token has no stored session, so no ID: only what this process
// remembers about it is dropped, and its next use asks the signer again.
func (h *NIP46Handler) Logout(ctx context.Context, session *Session) error {
	h.logger.Debug("Logging out session")

	h.sessionMu.Lock()
	delete(h.sessionCache, session.Token)
	h.sessionMu.Unlock()

	if session.ID == "" {
		return nil
	}
	return h.sessionStore.DeleteSession(ctx, session.ID)
}
