// Package transport provides email transport mechanisms.
package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/logsafe"
	"io"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-smtp"
	"go.uber.org/zap"
)

// loadTLSCert loads a TLS certificate from files
func loadTLSCert(certFile, keyFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
	}, nil
}

// SMTPServerConfig contains configuration for the inbound SMTP server
type SMTPServerConfig struct {
	// ListenAddr is the address to listen on (e.g., ":25" or "0.0.0.0:25")
	ListenAddr string

	// Domain is the server's hostname for SMTP HELO/EHLO
	Domain string

	// AllowedDomains are the domains we accept mail for
	// If empty, accepts mail for any domain
	AllowedDomains []string

	// MaxMessageSize is the maximum message size in bytes (default: 25MB)
	MaxMessageSize int

	// MaxRecipients is the maximum number of recipients per message (default: 100)
	MaxRecipients int

	// ReadTimeout is the timeout for reading from connections (default: 60s)
	ReadTimeout time.Duration

	// WriteTimeout is the timeout for writing to connections (default: 60s)
	WriteTimeout time.Duration

	// RequireTLS requires STARTTLS before accepting mail
	RequireTLS bool

	// TLSCertFile is the path to the TLS certificate file
	TLSCertFile string

	// TLSKeyFile is the path to the TLS key file
	TLSKeyFile string

	// EnableSPF enables SPF validation for incoming mail
	EnableSPF bool

	// SPFFailAction determines what happens when SPF fails
	// "reject" = reject the message, "tag" = accept but tag, "none" = ignore
	SPFFailAction string
}

// DefaultSMTPServerConfig returns sensible defaults for the SMTP server
func DefaultSMTPServerConfig() *SMTPServerConfig {
	return &SMTPServerConfig{
		ListenAddr:     ":25",
		Domain:         "localhost",
		MaxMessageSize: 25 * 1024 * 1024, // 25MB
		MaxRecipients:  100,
		ReadTimeout:    60 * time.Second,
		WriteTimeout:   60 * time.Second,
		RequireTLS:     false,
	}
}

// MessageHandler processes incoming email messages
type MessageHandler interface {
	// HandleMessage is called when a complete message has been received
	// from is the envelope sender, to is the list of envelope recipients
	HandleMessage(ctx context.Context, from string, to []string, data []byte) error
}

// RecipientValidator validates if we should accept mail for a recipient
type RecipientValidator interface {
	// ValidateRecipient checks if we accept mail for the given address
	// Returns nil if valid, error otherwise
	ValidateRecipient(ctx context.Context, address string) error
}

// SMTPServer is an inbound SMTP server using emersion/go-smtp
type SMTPServer struct {
	config        *SMTPServerConfig
	server        *smtp.Server
	handler       MessageHandler
	validator     RecipientValidator
	rateLimiter   *RateLimiter
	spfValidator  *SPFValidator
	dkimVerifier  *DKIMVerifier
	bounceHandler *BounceHandler
	fblHandler    *FBLHandler
	logger        *zap.Logger

	mu      sync.Mutex
	running bool
}

// SMTPServerOption configures an SMTPServer
type SMTPServerOption func(*SMTPServer)

// WithRateLimiter adds rate limiting to the SMTP server
func WithRateLimiter(rl *RateLimiter) SMTPServerOption {
	return func(s *SMTPServer) {
		s.rateLimiter = rl
	}
}

// WithSPFValidator adds SPF validation to the SMTP server
func WithSPFValidator(v *SPFValidator) SMTPServerOption {
	return func(s *SMTPServer) {
		s.spfValidator = v
	}
}

// WithDKIMVerifier makes the SMTP server check DKIM signatures, for the label on
// the letter
func WithDKIMVerifier(v *DKIMVerifier) SMTPServerOption {
	return func(s *SMTPServer) {
		s.dkimVerifier = v
	}
}

// WithBounceHandler adds bounce handling to the SMTP server
func WithBounceHandler(h *BounceHandler) SMTPServerOption {
	return func(s *SMTPServer) {
		s.bounceHandler = h
	}
}

// WithFBLHandler adds feedback-loop (spam complaint) ingestion to the SMTP
// server.
func WithFBLHandler(h *FBLHandler) SMTPServerOption {
	return func(s *SMTPServer) {
		s.fblHandler = h
	}
}

// withDefaults returns a copy of config with every zero-valued field filled from
// DefaultSMTPServerConfig.
//
// WHY PER-FIELD AND NOT JUST `if config == nil`
//
// It previously only substituted defaults for a nil config. cmd/email/main.go
// passes a NON-nil struct literal that sets five fields — ListenAddr, Domain,
// AllowedDomains and the two TLS paths — and leaves the rest at Go's zero value.
// The defaults were therefore never applied in production, and the effects were
// severe and silent:
//
//	MaxMessageSize 0 -> maxSize 0 -> `if n > maxSize` rejects EVERY message with
//	                    552 5.3.4 "Message too large". Inbound mail has never
//	                    worked; a one-line reply from Gmail bounced exactly like
//	                    a 30MB attachment would.
//	MaxRecipients  0 -> recipient limiting disabled/undefined.
//	ReadTimeout    0 -> no read deadline: a stalled peer holds a connection and
//	WriteTimeout   0    its goroutine indefinitely. That is a slowloris away from
//	                    exhausting the server, and it never announced itself.
//
// A partial struct literal is the normal way to configure something in Go, so
// the constructor must tolerate one. Filling per field means a caller can set
// only what it cares about and still get safe limits — the failure mode that
// produced a total inbound outage cannot recur by omission.
//
// The config is COPIED rather than mutated: callers do not expect a constructor
// to rewrite the struct they passed in.
func withDefaults(config *SMTPServerConfig) *SMTPServerConfig {
	d := DefaultSMTPServerConfig()
	if config == nil {
		return d
	}

	c := *config // copy; never mutate the caller's struct
	if c.ListenAddr == "" {
		c.ListenAddr = d.ListenAddr
	}
	if c.Domain == "" {
		c.Domain = d.Domain
	}
	if c.MaxMessageSize <= 0 {
		c.MaxMessageSize = d.MaxMessageSize
	}
	if c.MaxRecipients <= 0 {
		c.MaxRecipients = d.MaxRecipients
	}
	if c.ReadTimeout <= 0 {
		c.ReadTimeout = d.ReadTimeout
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = d.WriteTimeout
	}
	return &c
}

// NewSMTPServer creates a new inbound SMTP server
func NewSMTPServer(config *SMTPServerConfig, handler MessageHandler, validator RecipientValidator, logger *zap.Logger, opts ...SMTPServerOption) *SMTPServer {
	config = withDefaults(config)

	s := &SMTPServer{
		config:    config,
		handler:   handler,
		validator: validator,
		logger:    logger,
	}

	// Apply options
	for _, opt := range opts {
		opt(s)
	}

	// Create the backend
	backend := &smtpBackend{
		server: s,
		logger: logger,
	}

	// Create the SMTP server
	server := smtp.NewServer(backend)
	server.ErrorLog = logsafe.StdLog(logger)
	server.Addr = config.ListenAddr
	server.Domain = config.Domain
	server.MaxMessageBytes = int64(config.MaxMessageSize)
	server.MaxLineLength = maxLine
	server.MaxRecipients = config.MaxRecipients
	server.ReadTimeout = config.ReadTimeout
	server.WriteTimeout = config.WriteTimeout
	server.AllowInsecureAuth = !config.RequireTLS

	s.server = server

	return s
}

// Start starts the SMTP server
func (s *SMTPServer) Start() error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("server already running")
	}
	s.running = true
	s.mu.Unlock()

	s.logger.Info("Starting inbound SMTP server",
		zap.String("addr", s.config.ListenAddr),
		zap.String("domain", s.config.Domain))

	// Start with or without TLS
	if s.config.TLSCertFile != "" && s.config.TLSKeyFile != "" {
		// Load TLS config
		cert, err := loadTLSCert(s.config.TLSCertFile, s.config.TLSKeyFile)
		if err != nil {
			return fmt.Errorf("failed to load TLS certificate: %w", err)
		}
		s.server.TLSConfig = cert
		return s.server.ListenAndServeTLS()
	}

	return s.server.ListenAndServe()
}

// Stop gracefully stops the SMTP server
func (s *SMTPServer) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.running {
		return nil
	}

	s.logger.Info("Stopping inbound SMTP server")
	s.running = false
	return s.server.Close()
}

// Addr returns the server's listen address
func (s *SMTPServer) Addr() string {
	return s.config.ListenAddr
}

// smtpBackend implements smtp.Backend
type smtpBackend struct {
	server *SMTPServer
	logger *zap.Logger
}

// NewSession implements smtp.Backend
func (b *smtpBackend) NewSession(c *smtp.Conn) (smtp.Session, error) {
	remoteAddr := c.Conn().RemoteAddr().String()
	clientIP := extractIP(remoteAddr)

	b.logger.Debug("New SMTP session")

	// Check rate limits for connection
	if b.server.rateLimiter != nil {
		if err := b.server.rateLimiter.AllowConnection(clientIP); err != nil {
			b.logger.Warn("Connection rate limited",
				zap.String("client_ip", clientIP),
				zap.Error(err))
			return nil, &smtp.SMTPError{
				Code:         421,
				EnhancedCode: smtp.EnhancedCode{4, 7, 0},
				Message:      "Too many connections, please try again later",
			}
		}
	}

	return &smtpSession{
		backend:  b,
		conn:     c,
		clientIP: clientIP,
		logger:   b.logger,
	}, nil
}

// extractIP extracts the IP address from a remote address string
func extractIP(addr string) string {
	// Handle IPv6 addresses like [::1]:1234
	if idx := strings.LastIndex(addr, "]:"); idx != -1 {
		return strings.TrimPrefix(addr[:idx+1], "[")
	}
	// Handle IPv4 addresses like 192.168.1.1:1234
	if idx := strings.LastIndex(addr, ":"); idx != -1 {
		return addr[:idx]
	}
	return addr
}

// smtpSession implements smtp.Session
type smtpSession struct {
	backend  *smtpBackend
	conn     *smtp.Conn
	clientIP string
	logger   *zap.Logger

	from       string
	fromDomain string
	to         []string
	spfResult  *SPFCheckResult
}

// Mail implements smtp.Session - handles MAIL FROM command
func (s *smtpSession) Mail(from string, opts *smtp.MailOptions) error {
	s.logger.Debug("MAIL FROM")

	// Basic validation of sender address
	if from == "" {
		// Empty sender is allowed for bounces (RFC 5321)
		s.from = ""
		return nil
	}

	// Parse and validate the address format
	addr, err := mail.ParseAddress(from)
	if err != nil {
		// Try with angle brackets
		addr, err = mail.ParseAddress("<" + from + ">")
		if err != nil {
			s.logger.Debug("Invalid sender address", zap.Error(err))
			return &smtp.SMTPError{
				Code:         553,
				EnhancedCode: smtp.EnhancedCode{5, 1, 3},
				Message:      "Invalid sender address",
			}
		}
	}

	s.from = addr.Address

	// Extract domain for SPF check
	parts := strings.Split(s.from, "@")
	if len(parts) == 2 {
		s.fromDomain = parts[1]
	}

	// Perform SPF validation if enabled
	if s.backend.server.spfValidator != nil && s.backend.server.config.EnableSPF && s.fromDomain != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		s.spfResult = s.backend.server.spfValidator.Check(ctx, s.clientIP, s.fromDomain, s.from)
		s.logger.Debug("SPF check result",
			zap.String("client_ip", s.clientIP),
			zap.String("result", string(s.spfResult.Result)))

		// Handle SPF failure based on policy
		if s.spfResult.Result == SPFFail && s.backend.server.config.SPFFailAction == "reject" {
			return &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 7, 23},
				Message:      fmt.Sprintf("SPF validation failed: %s", s.spfResult.Explanation),
			}
		}
	}

	return nil
}

// Rcpt implements smtp.Session - handles RCPT TO command
func (s *smtpSession) Rcpt(to string, opts *smtp.RcptOptions) error {
	s.logger.Debug("RCPT TO")

	// Parse the address
	addr, err := mail.ParseAddress(to)
	if err != nil {
		// Try with angle brackets
		addr, err = mail.ParseAddress("<" + to + ">")
		if err != nil {
			return &smtp.SMTPError{
				Code:         553,
				EnhancedCode: smtp.EnhancedCode{5, 1, 3},
				Message:      "Invalid recipient address",
			}
		}
	}

	recipient := addr.Address

	// Check if we accept mail for this domain
	if len(s.backend.server.config.AllowedDomains) > 0 {
		parts := strings.Split(recipient, "@")
		if len(parts) != 2 {
			return &smtp.SMTPError{
				Code:         553,
				EnhancedCode: smtp.EnhancedCode{5, 1, 3},
				Message:      "Invalid recipient address format",
			}
		}

		domain := strings.ToLower(parts[1])
		allowed := false
		for _, d := range s.backend.server.config.AllowedDomains {
			if strings.ToLower(d) == domain {
				allowed = true
				break
			}
		}

		if !allowed {
			s.logger.Debug("Recipient domain not allowed",
				zap.String("recipient_domain", logsafe.Domain(recipient)),
				zap.String("domain", domain))
			return &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 1, 1},
				Message:      "Recipient domain not accepted",
			}
		}
	}

	// Validate the recipient exists (if validator is configured)
	if s.backend.server.validator != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := s.backend.server.validator.ValidateRecipient(ctx, recipient); err != nil {
			s.logger.Debug("Recipient validation failed",
				zap.String("recipient_domain", logsafe.Domain(recipient)),
				zap.Error(err))
			if errors.Is(err, ErrRecipientLookup) {
				return &smtp.SMTPError{
					Code:         451,
					EnhancedCode: smtp.EnhancedCode{4, 3, 0},
					Message:      "Cannot check the recipient right now, please retry",
				}
			}
			return &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 1, 1},
				Message:      "User unknown",
			}
		}
	}

	s.to = append(s.to, recipient)
	return nil
}

// maxLine is the longest line taken in. The standard says 998 bytes, but HTML
// mail and reports do have longer ones, and others accept them. The library's
// own limit of 2000 was answered with "try again" until the sender gave up. It
// sees only part of what comes by BDAT; longestLine makes that the same.
const maxLine = 1 << 20

func longestLine(data []byte) int {
	longest := 0
	for line := range bytes.Lines(data) {
		longest = max(longest, len(line))
	}
	return longest
}

// Data implements smtp.Session - handles DATA command
func (s *smtpSession) Data(r io.Reader) error {
	s.logger.Debug("DATA", zap.Int("recipient_count", len(s.to)))

	// Check rate limits for message
	if s.backend.server.rateLimiter != nil {
		if err := s.backend.server.rateLimiter.AllowMessage(s.clientIP, len(s.to)); err != nil {
			s.logger.Warn("Message rate limited",
				zap.String("client_ip", s.clientIP),
				zap.Error(err))
			return &smtp.SMTPError{
				Code:         451,
				EnhancedCode: smtp.EnhancedCode{4, 7, 0},
				Message:      "Too many messages, please try again later",
			}
		}
	}

	// Read the message data
	var buf bytes.Buffer
	maxSize := int64(s.backend.server.config.MaxMessageSize)
	limitedReader := io.LimitReader(r, maxSize+1)

	n, err := buf.ReadFrom(limitedReader)
	if errors.Is(err, smtp.ErrTooLongLine) || err == nil && longestLine(buf.Bytes()) > maxLine {
		return &smtp.SMTPError{
			Code:         554,
			EnhancedCode: smtp.EnhancedCode{5, 6, 0},
			Message:      "A line of this message is too long",
		}
	}
	if err != nil {
		s.logger.Error("Failed to read message data", zap.Error(err))
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 3, 0},
			Message:      "Error reading message",
		}
	}

	if n > maxSize {
		return &smtp.SMTPError{
			Code:         552,
			EnhancedCode: smtp.EnhancedCode{5, 3, 4},
			Message:      "Message too large",
		}
	}

	data := buf.Bytes()

	// Check if this is a feedback-loop complaint. This runs before the bounce
	// check because an ARF report is also a multipart/report and would otherwise
	// be misfiled as a bounce, turning the strongest abuse signal into the
	// weaker one.
	if s.backend.server.fblHandler != nil && s.backend.server.fblHandler.IsComplaint(data) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		if err := s.backend.server.fblHandler.ProcessComplaint(ctx, data); err != nil {
			s.logger.Error("Failed to process spam complaint",
				zap.Error(err))
		} else {
			// Complaint recorded; do not deliver the report as ordinary mail.
			return nil
		}
	}

	// DKIM only says whose signature the letter has; nothing is refused for it.
	var dkimResult *DKIMVerificationResult
	if s.backend.server.dkimVerifier != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		dkimResult = s.backend.server.dkimVerifier.Verify(ctx, data)
		cancel()
	}

	if err := s.handOver(dkimResult, data); err != nil {
		return err
	}

	s.logger.Info("Message received",
		zap.Int("recipient_count", len(s.to)),
		zap.Int64("size", n),
		zap.String("spf", s.spfResultString()),
		zap.String("dkim", dkimResultString(dkimResult)))

	return nil
}

// handOver delivers the message and returns the SMTP answer. Nothing here sends
// mail, so a delivered bounce cannot start a loop.
func (s *smtpSession) handOver(dkimResult *DKIMVerificationResult, data []byte) error {
	tempFail := &smtp.SMTPError{
		Code:         451,
		EnhancedCode: smtp.EnhancedCode{4, 0, 0},
		Message:      "Temporary failure, please retry",
	}
	if s.backend.server.handler == nil {
		s.logger.Error("No message handler configured; refusing mail rather than dropping it")
		return tempFail
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ctx = contextWithVerificationResults(ctx, s.spfResult, dkimResult)

	err := s.backend.server.handler.HandleMessage(ctx, s.from, s.to, data)
	if err != nil {
		s.logger.Error("Failed to handle message",
			zap.Int("recipient_count", len(s.to)),
			zap.Error(err))
		if !isPermanentError(err) {
			return tempFail // retried, so not recorded as a bounce yet
		}
	}

	s.recordBounce(data)

	if err != nil {
		return &smtp.SMTPError{
			Code:         550,
			EnhancedCode: smtp.EnhancedCode{5, 0, 0},
			Message:      "Message rejected",
		}
	}
	return nil
}

// recordBounce notes a bounce for the sending account's statistics. The message
// itself is delivered like any other: its recipient needs to know their mail
// bounced, and IsBounce is a guess (an out-of-office reply has an empty sender,
// and anyone may write "undeliverable" in a subject).
func (s *smtpSession) recordBounce(data []byte) {
	h := s.backend.server.bounceHandler
	if h == nil || !h.IsBounce(s.from, data) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := h.ProcessBounce(ctx, s.from, s.to, data); err != nil {
		s.logger.Error("Failed to record bounce", zap.Error(err))
	}
}

// spfResultString returns a string representation of the SPF result
func (s *smtpSession) spfResultString() string {
	if s.spfResult == nil {
		return "none"
	}
	return string(s.spfResult.Result)
}

// dkimResultString returns a string representation of the DKIM result
func dkimResultString(r *DKIMVerificationResult) string {
	if r == nil {
		return "none"
	}
	if r.Valid() {
		return "pass"
	}
	if len(r.Signatures) == 0 {
		return "none"
	}
	return "fail"
}

// Context key for SPF result
type spfResultKeyType string

const spfResultKey spfResultKeyType = "spf_result"

// contextWithVerificationResults adds verification results to a context
func contextWithVerificationResults(ctx context.Context, spf *SPFCheckResult, dkim *DKIMVerificationResult) context.Context {
	if spf != nil {
		ctx = context.WithValue(ctx, spfResultKey, spf)
	}
	if dkim != nil {
		// dkimResultKey is defined in dkim_verify.go
		ctx = context.WithValue(ctx, dkimResultKey, dkim)
	}
	return ctx
}

// GetSPFResult retrieves the SPF result from a context
func GetSPFResult(ctx context.Context) *SPFCheckResult {
	if v := ctx.Value(spfResultKey); v != nil {
		return v.(*SPFCheckResult)
	}
	return nil
}

// Reset implements smtp.Session
func (s *smtpSession) Reset() {
	s.from = ""
	s.to = nil
}

// Logout implements smtp.Session
func (s *smtpSession) Logout() error {
	s.logger.Debug("SMTP session closed")
	return nil
}

// ErrRecipientLookup is wrapped by a RecipientValidator that could not find out
// whether the recipient exists. The sender is told to retry: "User unknown"
// would make it give up on a mailbox that may well exist.
var ErrRecipientLookup = errors.New("recipient lookup failed")

// PermanentError marks an error as permanent (5xx)
type PermanentError struct {
	Err error
}

func (e *PermanentError) Error() string {
	return e.Err.Error()
}

func (e *PermanentError) Unwrap() error {
	return e.Err
}

// NewPermanentError wraps an error as a permanent error
func NewPermanentError(err error) error {
	return &PermanentError{Err: err}
}

// isPermanentError checks if an error should result in a 5xx response
func isPermanentError(err error) bool {
	var permErr *PermanentError
	return errors.As(err, &permErr)
}

// SimpleRecipientValidator validates recipients against a list of allowed domains
type SimpleRecipientValidator struct {
	AllowedDomains []string
}

// ValidateRecipient implements RecipientValidator
func (v *SimpleRecipientValidator) ValidateRecipient(ctx context.Context, address string) error {
	parts := strings.Split(address, "@")
	if len(parts) != 2 {
		return fmt.Errorf("invalid address format")
	}

	if len(v.AllowedDomains) == 0 {
		return nil
	}

	domain := strings.ToLower(parts[1])
	for _, d := range v.AllowedDomains {
		if strings.ToLower(d) == domain {
			return nil
		}
	}

	return fmt.Errorf("domain not accepted: %s", domain)
}
