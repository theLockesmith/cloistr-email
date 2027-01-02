package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	neturl "net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-email/configs"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"go.uber.org/zap"
)

// PostgreSQL database wrapper
type PostgreSQL struct {
	db     *sql.DB
	logger *zap.Logger
}

// NewPostgres creates a new PostgreSQL database connection
func NewPostgres(databaseURL string, logger *zap.Logger) (*PostgreSQL, error) {
	logger.Info("Initializing PostgreSQL")

	db, err := sql.Open("postgres", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", RedactDSNError(err, databaseURL))
	}

	// Configure connection pool
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)

	// Test connection
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("failed to connect to database: %w", RedactDSNError(err, databaseURL))
	}

	logger.Info("PostgreSQL connection established")

	return &PostgreSQL{
		db:     db,
		logger: logger,
	}, nil
}

var (
	// queryPasswordRe matches a password carried as a URL query parameter.
	queryPasswordRe = regexp.MustCompile(`(?i)([?&](?:password|pass|pwd)=)([^&#]*)`)
	// kvPasswordRe matches password=value in a key=value DSN; the value may be
	// single-quoted (libpq syntax).
	kvPasswordRe = regexp.MustCompile(`(?i)(\bpassword\s*=\s*)('(?:[^'\\]|\\.)*'|\S*)`)
)

// maskDatabaseURL hides credentials in a database or Redis URL, or a key=value
// DSN, for logging. In a URL the userinfo ends at the LAST '@' before the
// query, so a password containing '@' or '/' is masked whole; a ?password=
// parameter is masked too.
func maskDatabaseURL(s string) string {
	idx := strings.Index(s, "://")
	if idx <= 0 {
		return kvPasswordRe.ReplaceAllString(s, "${1}***")
	}
	rest := s[idx+3:]
	authEnd := len(rest)
	if end := strings.IndexAny(rest, "?#"); end >= 0 {
		authEnd = end
	}
	if at := strings.LastIndex(rest[:authEnd], "@"); at >= 0 {
		rest = "***:***@" + rest[at+1:]
	}
	return s[:idx+3] + queryPasswordRe.ReplaceAllString(rest, "${1}***")
}

// dsnPasswords returns the password(s) written in dsn, raw and URL-decoded,
// so they can be scrubbed from text that repeats the DSN.
func dsnPasswords(dsn string) []string {
	var raw []string
	if idx := strings.Index(dsn, "://"); idx > 0 {
		rest := dsn[idx+3:]
		authEnd := len(rest)
		if end := strings.IndexAny(rest, "?#"); end >= 0 {
			authEnd = end
		}
		if at := strings.LastIndex(rest[:authEnd], "@"); at >= 0 {
			if c := strings.Index(rest[:at], ":"); c >= 0 {
				raw = append(raw, rest[c+1:at])
			}
		}
		for _, m := range queryPasswordRe.FindAllStringSubmatch(rest, -1) {
			raw = append(raw, m[2])
		}
	} else {
		for _, m := range kvPasswordRe.FindAllStringSubmatch(dsn, -1) {
			raw = append(raw, m[2], strings.Trim(m[2], "'"))
		}
	}
	var out []string
	for _, p := range raw {
		if p == "" {
			continue
		}
		out = append(out, p)
		if dec, err := neturl.QueryUnescape(p); err == nil && dec != p && dec != "" {
			out = append(out, dec)
		}
		if dec, err := neturl.PathUnescape(p); err == nil && dec != p && dec != "" {
			out = append(out, dec)
		}
	}
	return out
}

// redactedError carries only the scrubbed message: no Unwrap, so nothing that
// walks the chain can reach the original text.
type redactedError struct{ msg string }

func (e *redactedError) Error() string { return e.msg }

// RedactDSNError scrubs dsn's password from err's message. Use it on any error
// from code that was handed the DSN (driver parse and connect errors, and
// libraries such as platform.NewClient), since those may repeat the DSN.
func RedactDSNError(err error, dsn string) error {
	if err == nil {
		return nil
	}
	// A URL parse error is never echoed: its text repeats the input, and a
	// password containing '/' is reported as a stray "port" fragment that no
	// scrub of the whole password can match.
	var ue *neturl.Error
	if errors.As(err, &ue) {
		return &redactedError{msg: "connection URL could not be parsed (details withheld)"}
	}
	msg := err.Error()
	for _, p := range dsnPasswords(dsn) {
		msg = strings.ReplaceAll(msg, p, "***")
		// Errors built with %q show the password Go-quoted (p\"q for p"q).
		if q := strconv.Quote(p); q[1:len(q)-1] != p {
			msg = strings.ReplaceAll(msg, q[1:len(q)-1], "***")
		}
	}
	return &redactedError{msg: msg}
}

// Ping verifies database connectivity
func (db *PostgreSQL) Ping(ctx context.Context) error {
	return db.db.PingContext(ctx)
}

// Close closes the database connection
func (db *PostgreSQL) Close() error {
	db.logger.Info("Closing database connection")
	return db.db.Close()
}

// DB returns the underlying sql.DB for advanced operations
func (db *PostgreSQL) DB() *sql.DB {
	return db.db
}

// NewPostgresForTesting creates a PostgreSQL instance with a provided db connection
// This is intended for testing with mock databases
func NewPostgresForTesting(db *sql.DB, logger *zap.Logger) *PostgreSQL {
	return &PostgreSQL{
		db:     db,
		logger: logger,
	}
}

// ============================================================================
// Models
// ============================================================================

// Mailbox is the per-pubkey mailbox. There is exactly ONE mailbox per user
// (identified by their Nostr pubkey); every address they own — primary and
// aliases alike — is a delivery route into this single mailbox.
//
// Identity itself lives in the shared platform tables (public.users /
// public.addresses, owned by cloistr-me). cloistr-email deliberately keeps no
// private identity table; Pubkey here is resolved from public.addresses and is
// not FK-enforced (the cloistr_email role has SELECT but not REFERENCES on the
// shared schema), so ownership is validated in the application layer.
type Mailbox struct {
	Pubkey      string
	DisplayName *string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	DeletedAt   *time.Time
}

// Email represents an email message
type Email struct {
	ID              string
	MailboxPubkey   string
	MessageID       *string
	FromAddress     string
	ToAddress       string  // received: the address delivered to; sent: first recipient
	ToList          *string // everyone in To, comma separated (migration 017); nil on older rows
	CC              *string
	BCC             *string
	Subject         string
	Body            string
	HTMLBody        *string
	IsEncrypted     bool
	EncryptionNonce *string
	EncryptionMode  *string // "none", "server", "client" — how Body is encrypted at rest
	SenderNpub      *string
	RecipientNpub   *string
	Direction       string // sent, received, draft
	Status          string // active, deleted, archived, spam
	ReadAt          *time.Time
	Folder          string
	Labels          []string

	// Threading (migration 012)
	InReplyTo  *string // RFC 2822 In-Reply-To header value
	References *string // RFC 2822 References header (space-separated)

	// Conversation threading (migration 015)
	ThreadID      *string  // opaque server-assigned UUID; COALESCE(thread_id, id) on read
	MessageIDNorm string   // normalised Message-ID; computed on insert
	RefIDsNorm    []string // normalised In-Reply-To + References ids; computed on insert
	SenderCheck   *string  // "nostr"|"domain"|"failed"|"none"; nil = stored before migration 015

	// Nostr signature verification (RFC-002)
	NostrVerified          bool
	NostrVerificationError *string
	NostrVerifiedAt        *time.Time

	// Populated by ListEmails via a subquery; not a stored column.
	HasAttachments bool

	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt *time.Time
}

// Contact represents an address book entry
type Contact struct {
	ID            string
	MailboxPubkey string
	Email         string
	Name          *string
	Npub          *string
	Notes         *string
	Organization  *string
	Phone         *string
	AlwaysEncrypt bool
	Blocked       bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
	DeletedAt     *time.Time
}

// Attachment represents an email attachment
type Attachment struct {
	ID            string
	EmailID       string
	Filename      string
	ContentType   *string
	SizeBytes     *int64
	BlossomSHA256 *string
	BlossomURL    *string
	// BlobKey is the blob's random key wrapped under the attachment KEK
	// (internal/blobseal). Nil when the server did not seal the blob.
	BlobKey   *string
	CreatedAt time.Time
}

// NIP05CacheEntry represents a cached NIP-05 lookup
type NIP05CacheEntry struct {
	ID        string
	Email     string
	Npub      *string
	CachedAt  time.Time
	ExpiresAt *time.Time
	Valid     bool
}

// AuditLogEntry represents an audit log record
type AuditLogEntry struct {
	ID            string
	MailboxPubkey *string
	Action        string
	ResourceType  *string
	ResourceID    *string
	Details       map[string]interface{}
	IPAddress     *string
	UserAgent     *string
	CreatedAt     time.Time
}

// ListOptions provides pagination and filtering options
type ListOptions struct {
	Limit     int
	Offset    int
	OrderBy   string
	OrderDesc bool
}

// DefaultListOptions returns sensible default options
func DefaultListOptions() ListOptions {
	return ListOptions{
		Limit:     50,
		Offset:    0,
		OrderBy:   "created_at",
		OrderDesc: true,
	}
}

// EmailFilter provides filtering options for email queries
type EmailFilter struct {
	Direction string   // sent, received, draft
	Status    string   // active, deleted, archived, spam
	Folder    string   // INBOX, Sent, Drafts, etc.
	Labels    []string // Custom labels
	Unread    *bool    // Filter by read status
	Starred   *bool    // Filter by starred status (\\Starred label)
	Search    string   // Full-text search in subject/body

	// Operator-style search fields (parsed from "from:alice to:bob subject:hello …")
	FromAddress   string     // match from_address (substring)
	ToAddress     string     // match to_address (substring)
	HasAttachment *bool      // emails that have at least one attachment row
	Before        *time.Time // created_at < Before
	After         *time.Time // created_at > After
	InReplyTo     string     // match in_reply_to exactly (thread fetch)
}

// ============================================================================
// Mailbox Operations
// ============================================================================
//
// Mailboxes are keyed by Nostr pubkey and are the ONLY per-user record
// cloistr-email owns. Identity (who owns which @cloistr.xyz address) lives in
// the shared platform tables and is resolved via the Address helpers below.

// GetMailboxByPubkey retrieves a mailbox by its owner pubkey.
// Returns (nil, nil) when the mailbox does not exist yet.
func (db *PostgreSQL) GetMailboxByPubkey(ctx context.Context, pubkey string) (*Mailbox, error) {
	db.logger.Debug("Getting mailbox by pubkey", zap.String("pubkey", pubkey))

	query := `
		SELECT pubkey, display_name, created_at, updated_at, deleted_at
		FROM mailboxes
		WHERE pubkey = $1 AND deleted_at IS NULL
	`

	mb := &Mailbox{}
	err := db.db.QueryRowContext(ctx, query, pubkey).Scan(
		&mb.Pubkey, &mb.DisplayName, &mb.CreatedAt, &mb.UpdatedAt, &mb.DeletedAt,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get mailbox by pubkey: %w", err)
	}

	return mb, nil
}

// SendState is a mailbox's outbound send state (migration 009). It is the
// email-local gate, distinct from users.enabled which is the platform-wide
// suspend hammer owned by cloistr-me.
type SendState struct {
	Enabled     bool
	Elevated    bool
	SuspendedAt *time.Time
}

// GetMailboxSendState returns the send state for a pubkey. A mailbox that does
// not exist yet is treated as enabled and non-elevated — the send path creates
// it on first send, and absence must not silently block a legitimate sender.
func (db *PostgreSQL) GetMailboxSendState(ctx context.Context, pubkey string) (SendState, error) {
	st := SendState{Enabled: true}
	err := db.db.QueryRowContext(ctx, `
		SELECT send_enabled, send_elevated, send_suspended_at
		FROM mailboxes WHERE pubkey = $1 AND deleted_at IS NULL
	`, pubkey).Scan(&st.Enabled, &st.Elevated, &st.SuspendedAt)
	if err == sql.ErrNoRows {
		return SendState{Enabled: true}, nil
	}
	if err != nil {
		return SendState{}, fmt.Errorf("failed to get mailbox send state: %w", err)
	}
	return st, nil
}

// SetMailboxSendEnabled flips the email-local send gate (used by the suspend
// ladder's hold/suspend rungs).
func (db *PostgreSQL) SetMailboxSendEnabled(ctx context.Context, pubkey string, enabled bool, suspendedAt *time.Time) error {
	_, err := db.db.ExecContext(ctx, `
		UPDATE mailboxes
		SET send_enabled = $2, send_suspended_at = $3, updated_at = CURRENT_TIMESTAMP
		WHERE pubkey = $1
	`, pubkey, enabled, suspendedAt)
	if err != nil {
		return fmt.Errorf("failed to set mailbox send state: %w", err)
	}
	return nil
}

// GetAccountCreatedAt reads the platform identity's creation time from the
// shared users table, for the "new account (<7d)" sub-cap. Returns ok=false when
// the identity has no users row yet (cloistr-me provisions it on first auth).
func (db *PostgreSQL) GetAccountCreatedAt(ctx context.Context, pubkey string) (time.Time, bool, error) {
	var created time.Time
	err := db.db.QueryRowContext(ctx,
		`SELECT created_at FROM public.users WHERE pubkey = $1`, pubkey).Scan(&created)
	if err == sql.ErrNoRows {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("failed to get account created_at: %w", err)
	}
	return created, true, nil
}

// AccountSuspended reports whether cloistr-me has suspended the account on the
// whole platform. Without a users row (cloistr-me writes it on first sign-in)
// nobody has suspended it.
func (db *PostgreSQL) AccountSuspended(ctx context.Context, pubkey string) (bool, error) {
	var suspended bool
	err := db.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM public.users WHERE pubkey = $1 AND NOT enabled)`, pubkey).Scan(&suspended)
	if err != nil {
		return false, fmt.Errorf("failed to read the account's state: %w", err)
	}
	return suspended, nil
}

// EnsureMailbox returns the mailbox for pubkey, creating it if absent.
//
// Mailbox creation is deliberately implicit: the authority on whether someone
// may receive mail is the shared addresses table, so once an address resolves
// to a pubkey the mailbox is just local storage for it. Callers MUST resolve
// and validate the address first.
func (db *PostgreSQL) EnsureMailbox(ctx context.Context, pubkey string) (*Mailbox, error) {
	query := `
		INSERT INTO mailboxes (pubkey)
		VALUES ($1)
		ON CONFLICT (pubkey) DO UPDATE SET updated_at = CURRENT_TIMESTAMP
		RETURNING pubkey, display_name, created_at, updated_at, deleted_at
	`

	mb := &Mailbox{}
	err := db.db.QueryRowContext(ctx, query, pubkey).Scan(
		&mb.Pubkey, &mb.DisplayName, &mb.CreatedAt, &mb.UpdatedAt, &mb.DeletedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to ensure mailbox: %w", err)
	}

	return mb, nil
}

// ============================================================================
// Email Operations
// ============================================================================

// ErrDuplicateMessage means the mailbox already holds this Message-ID in this
// direction (migration 013's unique index).
var ErrDuplicateMessage = errors.New("message already stored in this mailbox")

func isDuplicateMessage(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505" &&
		pqErr.Constraint == "emails_mailbox_direction_message_id_key"
}

// IsRefusedData reports whether PostgreSQL refused the data itself (class 22,
// data exception, or 54, a size limit), so the same write can never succeed.
func IsRefusedData(err error) bool {
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) {
		return false
	}
	class := pqErr.Code.Class()
	return class == "22" || class == "54"
}

// FindReceivedByMessageID returns the received message holding messageID in the
// mailbox, or nil. Deleted messages count: they still hold the ID, and a
// sender's retry must not bring one back. Only the fields that tell two
// messages apart are filled in.
func (db *PostgreSQL) FindReceivedByMessageID(ctx context.Context, mailboxPubkey, messageID string) (*Email, error) {
	e := &Email{MailboxPubkey: mailboxPubkey, MessageID: &messageID, Direction: "received"}
	err := db.db.QueryRowContext(ctx, `
		SELECT id, from_address, COALESCE(subject, ''), COALESCE(body, ''), html_body
		FROM emails
		WHERE mailbox_pubkey = $1 AND direction = 'received' AND message_id = $2
	`, mailboxPubkey, messageID).Scan(&e.ID, &e.FromAddress, &e.Subject, &e.Body, &e.HTMLBody)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to look up message id: %w", err)
	}
	return e, nil
}

// DiscardEmail removes a message that could not be stored completely, with its
// attachment rows. Not for user deletes, which go through DeleteEmail.
func (db *PostgreSQL) DiscardEmail(ctx context.Context, id string) error {
	if _, err := db.db.ExecContext(ctx, `DELETE FROM emails WHERE id = $1`, id); err != nil {
		return fmt.Errorf("failed to discard incomplete email: %w", err)
	}
	return nil
}

// CreateEmail creates a new email. It returns ErrDuplicateMessage when the
// mailbox already has the message.
func (db *PostgreSQL) CreateEmail(ctx context.Context, email *Email) error {
	db.logger.Debug("Creating email",
		zap.String("direction", email.Direction))

	if email.ID == "" {
		email.ID = uuid.New().String()
	}
	if email.Direction == "" {
		email.Direction = "sent"
	}
	if email.Status == "" {
		email.Status = "active"
	}
	if email.Folder == "" {
		switch email.Direction {
		case "sent":
			email.Folder = "Sent"
		case "draft":
			email.Folder = "Drafts"
		default:
			email.Folder = "INBOX"
		}
	}

	// Compute normalised threading fields before entering the transaction.
	email.MessageIDNorm = normMessageID(func() string {
		if email.MessageID != nil {
			return *email.MessageID
		}
		return ""
	}())
	email.RefIDsNorm = collectRefIDsNorm(email.InReplyTo, email.References)

	// Open a transaction so the advisory lock, INSERT and thread assignment are
	// atomic. Two replicas storing messages into the same mailbox at the same
	// instant will queue at the advisory lock and thread one after the other.
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin create-email transaction: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	// Per-mailbox advisory lock: serialises threading decisions within one
	// mailbox across all replicas. hashtext returns int4; cast to bigint.
	if _, err := tx.ExecContext(ctx,
		`SELECT pg_advisory_xact_lock(hashtext($1)::bigint)`,
		email.MailboxPubkey,
	); err != nil {
		return fmt.Errorf("failed to acquire mailbox threading lock: %w", err)
	}

	query := `
		INSERT INTO emails (
			id, mailbox_pubkey, message_id, from_address, to_address, cc, bcc,
			subject, body, html_body, is_encrypted, encryption_nonce, encryption_mode,
			sender_npub, recipient_npub, direction, status, folder, labels,
			in_reply_to, references_header,
			message_id_norm, ref_ids_norm, sender_check, to_list
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
		        $16, $17, $18, $19, $20, $21, $22, $23, $24, $25)
		RETURNING created_at, updated_at
	`

	msgNormVal := sql.NullString{String: email.MessageIDNorm, Valid: email.MessageIDNorm != ""}
	var refIDsNormPQ interface{}
	if len(email.RefIDsNorm) > 0 {
		refIDsNormPQ = pq.Array(email.RefIDsNorm)
	}

	if err := tx.QueryRowContext(ctx, query,
		email.ID, email.MailboxPubkey, email.MessageID, email.FromAddress, email.ToAddress,
		email.CC, email.BCC, email.Subject, email.Body, email.HTMLBody,
		email.IsEncrypted, email.EncryptionNonce, email.EncryptionMode, email.SenderNpub, email.RecipientNpub,
		email.Direction, email.Status, email.Folder, pq.Array(email.Labels),
		email.InReplyTo, email.References,
		msgNormVal, refIDsNormPQ, email.SenderCheck, email.ToList,
	).Scan(&email.CreatedAt, &email.UpdatedAt); err != nil {
		if isDuplicateMessage(err) {
			return fmt.Errorf("%w: %w", ErrDuplicateMessage, err)
		}
		return fmt.Errorf("failed to create email: %w", err)
	}

	// Assign thread_id (steps 1-4 of the threading design).
	if err := threadEmailTx(ctx, tx, email); err != nil {
		return fmt.Errorf("failed to thread email: %w", err)
	}

	// Persist the thread_id assignment.
	if _, err := tx.ExecContext(ctx,
		`UPDATE emails SET thread_id = $1::uuid WHERE id = $2`,
		email.ThreadID, email.ID,
	); err != nil {
		return fmt.Errorf("failed to store thread_id: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit create-email transaction: %w", err)
	}
	committed = true

	db.logger.Info("Email created", zap.String("id", email.ID))
	return nil
}

// GetEmail retrieves an email by ID
func (db *PostgreSQL) GetEmail(ctx context.Context, id string) (*Email, error) {
	db.logger.Debug("Getting email", zap.String("id", id))

	query := `
		SELECT id, mailbox_pubkey, message_id, from_address, to_address, cc, bcc,
		       subject, body, html_body, is_encrypted, encryption_nonce, encryption_mode,
		       sender_npub, recipient_npub, direction, status, read_at,
		       folder, labels, in_reply_to, references_header, created_at, updated_at, deleted_at,
		       COALESCE(thread_id::text, id::text),
		       COALESCE(message_id_norm, ''),
		       COALESCE(ref_ids_norm, ARRAY[]::text[]),
		       sender_check, to_list
		FROM emails
		WHERE id = $1 AND deleted_at IS NULL
	`

	email := &Email{}
	var labels pq.StringArray
	var refIDsNorm pq.StringArray
	var threadID string
	err := db.db.QueryRowContext(ctx, query, id).Scan(
		&email.ID, &email.MailboxPubkey, &email.MessageID, &email.FromAddress, &email.ToAddress,
		&email.CC, &email.BCC, &email.Subject, &email.Body, &email.HTMLBody,
		&email.IsEncrypted, &email.EncryptionNonce, &email.EncryptionMode, &email.SenderNpub, &email.RecipientNpub,
		&email.Direction, &email.Status, &email.ReadAt,
		&email.Folder, &labels, &email.InReplyTo, &email.References, &email.CreatedAt, &email.UpdatedAt, &email.DeletedAt,
		&threadID, &email.MessageIDNorm, &refIDsNorm, &email.SenderCheck, &email.ToList,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get email: %w", err)
	}

	email.Labels = labels
	email.RefIDsNorm = refIDsNorm
	email.ThreadID = &threadID
	return email, nil
}

// GetEmailByMessageID retrieves an email by its Message-ID header
func (db *PostgreSQL) GetEmailByMessageID(ctx context.Context, mailboxPubkey, messageID string) (*Email, error) {
	db.logger.Debug("Getting email by message ID", zap.String("message_id", messageID))

	query := `
		SELECT id, mailbox_pubkey, message_id, from_address, to_address, cc, bcc,
		       subject, body, html_body, is_encrypted, encryption_nonce, encryption_mode,
		       sender_npub, recipient_npub, direction, status, read_at,
		       folder, labels, in_reply_to, references_header, created_at, updated_at, deleted_at,
		       COALESCE(thread_id::text, id::text),
		       COALESCE(message_id_norm, ''),
		       COALESCE(ref_ids_norm, ARRAY[]::text[]),
		       sender_check, to_list
		FROM emails
		WHERE mailbox_pubkey = $1 AND message_id = $2 AND deleted_at IS NULL
	`

	email := &Email{}
	var labels pq.StringArray
	var refIDsNorm pq.StringArray
	var threadID string
	err := db.db.QueryRowContext(ctx, query, mailboxPubkey, messageID).Scan(
		&email.ID, &email.MailboxPubkey, &email.MessageID, &email.FromAddress, &email.ToAddress,
		&email.CC, &email.BCC, &email.Subject, &email.Body, &email.HTMLBody,
		&email.IsEncrypted, &email.EncryptionNonce, &email.EncryptionMode, &email.SenderNpub, &email.RecipientNpub,
		&email.Direction, &email.Status, &email.ReadAt,
		&email.Folder, &labels, &email.InReplyTo, &email.References, &email.CreatedAt, &email.UpdatedAt, &email.DeletedAt,
		&threadID, &email.MessageIDNorm, &refIDsNorm, &email.SenderCheck, &email.ToList,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get email by message ID: %w", err)
	}

	email.Labels = labels
	email.RefIDsNorm = refIDsNorm
	email.ThreadID = &threadID
	return email, nil
}

// appendEmailFilter appends SQL WHERE clauses for the common EmailFilter fields
// to baseQuery/args (starting at argCount). It is used by both ListEmails and
// ListThreads so the two paths share one code path and cannot drift.
func appendEmailFilter(baseQuery string, args []interface{}, argCount int, filter *EmailFilter) (string, []interface{}, int) {
	if filter == nil {
		return baseQuery, args, argCount
	}
	if filter.Direction != "" {
		argCount++
		baseQuery += fmt.Sprintf(" AND direction = $%d", argCount)
		args = append(args, filter.Direction)
	}
	if filter.Status != "" {
		argCount++
		baseQuery += fmt.Sprintf(" AND status = $%d", argCount)
		args = append(args, filter.Status)
	}
	if filter.Folder != "" {
		argCount++
		baseQuery += fmt.Sprintf(" AND folder = $%d", argCount)
		args = append(args, filter.Folder)
	}
	if filter.Unread != nil {
		if *filter.Unread {
			baseQuery += " AND read_at IS NULL"
		} else {
			baseQuery += " AND read_at IS NOT NULL"
		}
	}
	if filter.Starred != nil {
		if *filter.Starred {
			baseQuery += ` AND labels @> ARRAY['\Starred']`
		} else {
			baseQuery += ` AND NOT (COALESCE(labels, '{}') @> ARRAY['\Starred'])`
		}
	}
	if filter.Search != "" {
		argCount++
		searchArg := argCount
		baseQuery += fmt.Sprintf(" AND (subject ILIKE $%d OR (body ILIKE $%d AND is_encrypted IS NOT TRUE))", searchArg, searchArg)
		args = append(args, "%"+filter.Search+"%")
	}
	if len(filter.Labels) > 0 {
		argCount++
		baseQuery += fmt.Sprintf(" AND labels && $%d", argCount)
		args = append(args, pq.Array(filter.Labels))
	}
	if filter.FromAddress != "" {
		argCount++
		baseQuery += fmt.Sprintf(" AND from_address ILIKE $%d", argCount)
		args = append(args, "%"+filter.FromAddress+"%")
	}
	if filter.ToAddress != "" {
		argCount++
		baseQuery += fmt.Sprintf(" AND to_address ILIKE $%d", argCount)
		args = append(args, "%"+filter.ToAddress+"%")
	}
	if filter.HasAttachment != nil {
		if *filter.HasAttachment {
			baseQuery += " AND EXISTS (SELECT 1 FROM email.attachments a WHERE a.email_id = emails.id)"
		} else {
			baseQuery += " AND NOT EXISTS (SELECT 1 FROM email.attachments a WHERE a.email_id = emails.id)"
		}
	}
	if filter.Before != nil {
		argCount++
		baseQuery += fmt.Sprintf(" AND created_at < $%d", argCount)
		args = append(args, *filter.Before)
	}
	if filter.After != nil {
		argCount++
		baseQuery += fmt.Sprintf(" AND created_at > $%d", argCount)
		args = append(args, *filter.After)
	}
	if filter.InReplyTo != "" {
		argCount++
		baseQuery += fmt.Sprintf(" AND in_reply_to = $%d", argCount)
		args = append(args, filter.InReplyTo)
	}
	return baseQuery, args, argCount
}

// ListEmails lists emails for a user with filtering and pagination.
// When filter.Status == "deleted" the query returns only Trash rows
// (deleted_at IS NOT NULL) ordered by deleted_at DESC instead of created_at.
// Every other list keeps the deleted_at IS NULL guard.
func (db *PostgreSQL) ListEmails(ctx context.Context, mailboxPubkey string, filter *EmailFilter, opts ListOptions) ([]*Email, int, error) {
	db.logger.Debug("Listing emails",
		zap.Int("limit", opts.Limit),
		zap.Int("offset", opts.Offset))

	// Trash requests see only deleted rows; everything else sees only live rows.
	trashMode := filter != nil && filter.Status == "deleted"

	var deletedCond string
	if trashMode {
		// Drafts are deleted for good; one an old version marked is not shown.
		deletedCond = "AND deleted_at IS NOT NULL AND direction <> 'draft'"
	} else {
		deletedCond = "AND deleted_at IS NULL"
	}

	// Build the query
	baseQuery := fmt.Sprintf(`
		FROM emails
		WHERE mailbox_pubkey = $1 %s
	`, deletedCond)
	args := []interface{}{mailboxPubkey}
	argCount := 1

	// Apply filters via the shared builder.
	baseQuery, args, argCount = appendEmailFilter(baseQuery, args, argCount, filter)

	// Count total
	var total int
	countQuery := "SELECT COUNT(*) " + baseQuery
	if err := db.db.QueryRowContext(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count emails: %w", err)
	}

	// Get paginated results
	orderDir := "DESC"
	if !opts.OrderDesc {
		orderDir = "ASC"
	}
	orderBy := opts.OrderBy
	if orderBy == "" {
		if trashMode {
			// Trash lists newest deletion first.
			orderBy = "deleted_at"
		} else {
			orderBy = "created_at"
		}
	}

	selectQuery := fmt.Sprintf(`
		SELECT id, mailbox_pubkey, message_id, from_address, to_address, cc, bcc,
		       subject, body, html_body, is_encrypted, encryption_nonce, encryption_mode,
		       sender_npub, recipient_npub, direction, status, read_at,
		       folder, labels, in_reply_to, references_header, created_at, updated_at, deleted_at,
		       EXISTS (SELECT 1 FROM attachments a WHERE a.email_id = emails.id) AS has_attachments,
		       COALESCE(thread_id::text, id::text),
		       COALESCE(message_id_norm, ''),
		       COALESCE(ref_ids_norm, ARRAY[]::text[]),
		       sender_check
		%s
		ORDER BY %s %s
		LIMIT $%d OFFSET $%d
	`, baseQuery, orderBy, orderDir, argCount+1, argCount+2)

	args = append(args, opts.Limit, opts.Offset)

	rows, err := db.db.QueryContext(ctx, selectQuery, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list emails: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var emails []*Email
	for rows.Next() {
		email := &Email{}
		var labels pq.StringArray
		var refIDsNorm pq.StringArray
		var threadID string
		err := rows.Scan(
			&email.ID, &email.MailboxPubkey, &email.MessageID, &email.FromAddress, &email.ToAddress,
			&email.CC, &email.BCC, &email.Subject, &email.Body, &email.HTMLBody,
			&email.IsEncrypted, &email.EncryptionNonce, &email.EncryptionMode, &email.SenderNpub, &email.RecipientNpub,
			&email.Direction, &email.Status, &email.ReadAt,
			&email.Folder, &labels, &email.InReplyTo, &email.References, &email.CreatedAt, &email.UpdatedAt, &email.DeletedAt,
			&email.HasAttachments,
			&threadID, &email.MessageIDNorm, &refIDsNorm, &email.SenderCheck,
		)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to scan email: %w", err)
		}
		email.Labels = labels
		email.RefIDsNorm = refIDsNorm
		email.ThreadID = &threadID
		emails = append(emails, email)
	}

	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("error iterating emails: %w", err)
	}

	return emails, total, nil
}

// UpdateEmail updates an email
func (db *PostgreSQL) UpdateEmail(ctx context.Context, email *Email) error {
	db.logger.Debug("Updating email", zap.String("id", email.ID))

	query := `
		UPDATE emails
		SET subject = $2, body = $3, html_body = $4, status = $5, folder = $6, labels = $7
		WHERE id = $1 AND deleted_at IS NULL
		RETURNING updated_at
	`

	err := db.db.QueryRowContext(ctx, query,
		email.ID, email.Subject, email.Body, email.HTMLBody, email.Status, email.Folder, pq.Array(email.Labels),
	).Scan(&email.UpdatedAt)

	if err == sql.ErrNoRows {
		return fmt.Errorf("email not found: %s", email.ID)
	}
	if err != nil {
		return fmt.Errorf("failed to update email: %w", err)
	}

	return nil
}

// ErrDraftNotFound is returned by UpdateDraft when id is not a live draft in
// the given mailbox: missing, deleted, someone else's, or not a draft.
var ErrDraftNotFound = errors.New("draft not found")

// UpdateDraft overwrites the editable fields of one of the mailbox's own
// drafts. The mailbox and direction are part of the WHERE clause, so a draft id
// from another mailbox, or the id of a sent or received message, matches
// nothing.
func (db *PostgreSQL) UpdateDraft(ctx context.Context, d *Email) error {
	query := `
		UPDATE emails
		SET to_address = $3, cc = $4, subject = $5, body = $6, is_encrypted = $7,
			encryption_mode = $8, in_reply_to = $9, references_header = $10,
			updated_at = CURRENT_TIMESTAMP
		WHERE id = $1 AND mailbox_pubkey = $2 AND direction = 'draft' AND deleted_at IS NULL
		RETURNING created_at, updated_at
	`
	err := db.db.QueryRowContext(ctx, query,
		d.ID, d.MailboxPubkey, d.ToAddress, d.CC, d.Subject, d.Body, d.IsEncrypted,
		d.EncryptionMode, d.InReplyTo, d.References,
	).Scan(&d.CreatedAt, &d.UpdatedAt)
	if err == sql.ErrNoRows {
		return ErrDraftNotFound
	}
	if err != nil {
		return fmt.Errorf("failed to update draft: %w", err)
	}
	return nil
}

// MarkEmailAsRead marks an email as read
func (db *PostgreSQL) MarkEmailAsRead(ctx context.Context, id string) error {
	db.logger.Debug("Marking email as read", zap.String("id", id))

	query := `UPDATE emails SET read_at = CURRENT_TIMESTAMP WHERE id = $1 AND read_at IS NULL AND deleted_at IS NULL`

	_, err := db.db.ExecContext(ctx, query, id)
	if err != nil {
		return fmt.Errorf("failed to mark email as read: %w", err)
	}

	return nil
}

// MarkEmailAsUnread clears the read_at timestamp so an email appears unread.
func (db *PostgreSQL) MarkEmailAsUnread(ctx context.Context, id string) error {
	db.logger.Debug("Marking email as unread", zap.String("id", id))

	_, err := db.db.ExecContext(ctx,
		`UPDATE emails SET read_at = NULL WHERE id = $1 AND deleted_at IS NULL`, id)
	if err != nil {
		return fmt.Errorf("failed to mark email as unread: %w", err)
	}
	return nil
}

// AddEmailLabel appends a label to an email if it is not already present.
func (db *PostgreSQL) AddEmailLabel(ctx context.Context, id, label string) error {
	db.logger.Debug("Adding label to email", zap.String("id", id))

	_, err := db.db.ExecContext(ctx, `
		UPDATE emails
		SET labels = array_append(labels, $2)
		WHERE id = $1 AND deleted_at IS NULL AND NOT (labels @> ARRAY[$2]::TEXT[])
	`, id, label)
	if err != nil {
		return fmt.Errorf("failed to add label: %w", err)
	}
	return nil
}

// RemoveEmailLabel removes a label from an email.
func (db *PostgreSQL) RemoveEmailLabel(ctx context.Context, id, label string) error {
	db.logger.Debug("Removing label from email", zap.String("id", id))

	_, err := db.db.ExecContext(ctx, `
		UPDATE emails
		SET labels = array_remove(labels, $2)
		WHERE id = $1 AND deleted_at IS NULL
	`, id, label)
	if err != nil {
		return fmt.Errorf("failed to remove label: %w", err)
	}
	return nil
}

// BulkMarkRead marks a set of emails as read.
func (db *PostgreSQL) BulkMarkRead(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := db.db.ExecContext(ctx,
		`UPDATE emails SET read_at = CURRENT_TIMESTAMP WHERE id = ANY($1) AND read_at IS NULL AND deleted_at IS NULL`,
		pq.Array(ids))
	if err != nil {
		return fmt.Errorf("failed to bulk mark read: %w", err)
	}
	return nil
}

// BulkMarkUnread clears read_at for a set of emails.
func (db *PostgreSQL) BulkMarkUnread(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := db.db.ExecContext(ctx,
		`UPDATE emails SET read_at = NULL WHERE id = ANY($1) AND deleted_at IS NULL`,
		pq.Array(ids))
	if err != nil {
		return fmt.Errorf("failed to bulk mark unread: %w", err)
	}
	return nil
}

// BulkMoveToFolder moves a set of emails to a folder.
func (db *PostgreSQL) BulkMoveToFolder(ctx context.Context, ids []string, folder string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := db.db.ExecContext(ctx,
		`UPDATE emails SET folder = $1 WHERE id = ANY($2) AND deleted_at IS NULL`,
		folder, pq.Array(ids))
	if err != nil {
		return fmt.Errorf("failed to bulk move: %w", err)
	}
	return nil
}

// BulkDelete soft-deletes a set of emails.
func (db *PostgreSQL) BulkDelete(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	// Drafts never go to Trash.
	if _, err := db.db.ExecContext(ctx,
		`DELETE FROM emails WHERE id = ANY($1) AND direction = 'draft'`, pq.Array(ids)); err != nil {
		return fmt.Errorf("failed to bulk delete drafts: %w", err)
	}
	_, err := db.db.ExecContext(ctx,
		`UPDATE emails SET deleted_at = CURRENT_TIMESTAMP, status = 'deleted' WHERE id = ANY($1) AND deleted_at IS NULL`,
		pq.Array(ids))
	if err != nil {
		return fmt.Errorf("failed to bulk delete: %w", err)
	}
	return nil
}

// BulkArchive moves a set of emails to the Archive folder.
func (db *PostgreSQL) BulkArchive(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := db.db.ExecContext(ctx,
		`UPDATE emails SET folder = 'Archive', status = 'archived' WHERE id = ANY($1) AND deleted_at IS NULL`,
		pq.Array(ids))
	if err != nil {
		return fmt.Errorf("failed to bulk archive: %w", err)
	}
	return nil
}

// MoveEmailToFolder moves an email to a different folder
func (db *PostgreSQL) MoveEmailToFolder(ctx context.Context, id, folder string) error {
	db.logger.Debug("Moving email to folder", zap.String("id", id), zap.String("folder", folder))

	query := `UPDATE emails SET folder = $2 WHERE id = $1 AND deleted_at IS NULL`

	result, err := db.db.ExecContext(ctx, query, id, folder)
	if err != nil {
		return fmt.Errorf("failed to move email: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return fmt.Errorf("email not found: %s", id)
	}

	return nil
}

// DeleteEmail soft-deletes an email
func (db *PostgreSQL) DeleteEmail(ctx context.Context, id string) error {
	db.logger.Debug("Deleting email", zap.String("id", id))

	query := `UPDATE emails SET deleted_at = CURRENT_TIMESTAMP, status = 'deleted' WHERE id = $1 AND deleted_at IS NULL`

	result, err := db.db.ExecContext(ctx, query, id)
	if err != nil {
		return fmt.Errorf("failed to delete email: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return fmt.Errorf("email not found: %s", id)
	}

	return nil
}

// GetEmailIncludingDeleted retrieves an email by ID regardless of deleted_at,
// but scoped to the given mailbox. Returns nil if not found (or not owned).
func (db *PostgreSQL) GetEmailIncludingDeleted(ctx context.Context, mailboxPubkey, id string) (*Email, error) {
	query := `
		SELECT id, mailbox_pubkey, message_id, from_address, to_address, cc, bcc,
		       subject, body, html_body, is_encrypted, encryption_nonce, encryption_mode,
		       sender_npub, recipient_npub, direction, status, read_at,
		       folder, labels, in_reply_to, references_header, created_at, updated_at, deleted_at,
		       COALESCE(thread_id::text, id::text),
		       COALESCE(message_id_norm, ''),
		       COALESCE(ref_ids_norm, ARRAY[]::text[]),
		       sender_check
		FROM emails
		WHERE id = $1 AND mailbox_pubkey = $2
	`
	email := &Email{}
	var labels pq.StringArray
	var refIDsNorm pq.StringArray
	var threadID string
	err := db.db.QueryRowContext(ctx, query, id, mailboxPubkey).Scan(
		&email.ID, &email.MailboxPubkey, &email.MessageID, &email.FromAddress, &email.ToAddress,
		&email.CC, &email.BCC, &email.Subject, &email.Body, &email.HTMLBody,
		&email.IsEncrypted, &email.EncryptionNonce, &email.EncryptionMode, &email.SenderNpub, &email.RecipientNpub,
		&email.Direction, &email.Status, &email.ReadAt,
		&email.Folder, &labels, &email.InReplyTo, &email.References, &email.CreatedAt, &email.UpdatedAt, &email.DeletedAt,
		&threadID, &email.MessageIDNorm, &refIDsNorm, &email.SenderCheck,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get email including deleted: %w", err)
	}
	email.Labels = labels
	email.RefIDsNorm = refIDsNorm
	email.ThreadID = &threadID
	return email, nil
}

// RestoreEmail clears deleted_at and sets status='active' for a Trash message.
// Reports whether a row was updated (false = not found or not in Trash). One
// that is being deleted for good right now counts as gone.
func (db *PostgreSQL) RestoreEmail(ctx context.Context, mailboxPubkey, id string) (bool, error) {
	res, err := db.db.ExecContext(ctx, `
		UPDATE emails
		SET deleted_at = NULL, status = 'active'
		WHERE id = (SELECT id FROM emails
		            WHERE id = $1 AND mailbox_pubkey = $2 AND deleted_at IS NOT NULL AND direction <> 'draft'
		            FOR UPDATE SKIP LOCKED)
	`, id, mailboxPubkey)
	if err != nil {
		return false, fmt.Errorf("restore email: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// TrashedMessage is a message in Trash and its files on Blossom.
type TrashedMessage struct {
	ID    string
	Files []TrashedFile
}

// TrashedFile is a stored file. Sealed ones were uploaded under Mail's service
// key; the others under the user's own, and only the user may delete them.
type TrashedFile struct {
	SHA256 string
	Sealed bool
}

// TrashQuery selects messages in a mailbox's Trash.
type TrashQuery struct {
	ID     string    // this message alone; empty for all
	Before time.Time // only what was deleted until then; zero for no limit
	Skip   []string  // not these
	Limit  int
}

// unsharedFiles selects an email's stored files. One that another message also
// names is left out: deleting it would take that message's file.
const unsharedFiles = `
	SELECT DISTINCT a.blossom_sha256, a.blob_key IS NOT NULL
	FROM attachments a
	WHERE a.email_id = $1 AND a.blossom_sha256 IS NOT NULL
	  AND NOT EXISTS (SELECT 1 FROM attachments o
	                  WHERE o.blossom_sha256 = a.blossom_sha256 AND o.email_id <> a.email_id)
	ORDER BY 1`

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func trashedFiles(ctx context.Context, q queryer, id string) ([]TrashedFile, error) {
	rows, err := q.QueryContext(ctx, unsharedFiles, id)
	if err != nil {
		return nil, fmt.Errorf("list stored files: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []TrashedFile
	for rows.Next() {
		var f TrashedFile
		if err := rows.Scan(&f.SHA256, &f.Sealed); err != nil {
			return nil, fmt.Errorf("scan stored file: %w", err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListTrashFiles returns messages in a mailbox's Trash with their stored files,
// newest deletion first, and how many match in all.
func (db *PostgreSQL) ListTrashFiles(ctx context.Context, mailboxPubkey string, q TrashQuery) ([]TrashedMessage, int, error) {
	before := sql.NullTime{Time: q.Before, Valid: !q.Before.IsZero()}
	rows, err := db.db.QueryContext(ctx, `
		SELECT id, count(*) OVER ()
		FROM emails
		WHERE mailbox_pubkey = $1 AND deleted_at IS NOT NULL
		  AND ($2 = '' OR id::text = $2)
		  AND ($3::timestamptz IS NULL OR deleted_at <= $3::timestamptz)
		  AND NOT (id::text = ANY($4::text[]))
		ORDER BY deleted_at DESC, id
		LIMIT $5
	`, mailboxPubkey, q.ID, before, pq.Array(append([]string{}, q.Skip...)), q.Limit)
	if err != nil {
		return nil, 0, fmt.Errorf("list trash: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []TrashedMessage
	total := 0
	for rows.Next() {
		var m TrashedMessage
		if err := rows.Scan(&m.ID, &total); err != nil {
			return nil, 0, fmt.Errorf("scan trash: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	for i := range out {
		if out[i].Files, err = trashedFiles(ctx, db.db, out[i].ID); err != nil {
			return nil, 0, err
		}
	}
	return out, total, nil
}

// Now is the database's clock, which also stamps deleted_at.
func (db *PostgreSQL) Now(ctx context.Context) (now time.Time, err error) {
	err = db.db.QueryRowContext(ctx, `SELECT CURRENT_TIMESTAMP`).Scan(&now)
	return now, err
}

// PurgeMessage removes one message in this mailbox's Trash for good. The row
// stays locked while deleteFiles removes its stored files, so it cannot be
// restored in between, and goes only when they are gone. Reports false when the
// message is not in Trash (any more).
func (db *PostgreSQL) PurgeMessage(ctx context.Context, mailboxPubkey, id string, deleteFiles func([]TrashedFile) error) (bool, error) {
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("purge message: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var locked string
	err = tx.QueryRowContext(ctx, `
		SELECT id FROM emails
		WHERE id = $1 AND mailbox_pubkey = $2 AND deleted_at IS NOT NULL
		FOR UPDATE
	`, id, mailboxPubkey).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("purge message: lock: %w", err)
	}
	files, err := trashedFiles(ctx, tx, id)
	if err != nil {
		return false, err
	}
	if err := deleteFiles(files); err != nil {
		return false, err
	}
	// Attachment rows go with it (ON DELETE CASCADE).
	if _, err := tx.ExecContext(ctx, `DELETE FROM emails WHERE id = $1`, id); err != nil {
		return false, fmt.Errorf("purge message: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("purge message: commit: %w", err)
	}
	return true, nil
}

// RemoveDeletedDrafts clears out drafts that are marked deleted. Drafts no
// longer go to Trash, but earlier versions marked one after every send, and
// restoring it could send the message twice. Runs at start-up, so it also
// catches what an old replica marks while a new one rolls out. A draft that is
// not deleted, and one with a stored file, is never touched.
func (db *PostgreSQL) RemoveDeletedDrafts(ctx context.Context) (int, error) {
	const which = `FROM emails WHERE direction = 'draft' AND deleted_at IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM attachments a WHERE a.email_id = emails.id AND a.blossom_sha256 IS NOT NULL)`
	var found int
	if err := db.db.QueryRowContext(ctx, `SELECT count(*) `+which).Scan(&found); err != nil {
		return 0, fmt.Errorf("count deleted drafts: %w", err)
	}
	if found == 0 {
		return 0, nil
	}
	db.logger.Info("Removing drafts that were already deleted", zap.Int("count", found))
	res, err := db.db.ExecContext(ctx, `DELETE `+which)
	if err != nil {
		return 0, fmt.Errorf("remove deleted drafts: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// HardDeleteDraft permanently removes a single draft (direction='draft') for a
// mailbox, regardless of deleted_at. Returns true when a row was deleted.
func (db *PostgreSQL) HardDeleteDraft(ctx context.Context, mailboxPubkey, id string) (bool, error) {
	res, err := db.db.ExecContext(ctx, `
		DELETE FROM emails
		WHERE id = $1 AND mailbox_pubkey = $2 AND direction = 'draft'
	`, id, mailboxPubkey)
	if err != nil {
		return false, fmt.Errorf("hard delete draft: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// GetEmailStats returns email statistics for a user
func (db *PostgreSQL) GetEmailStats(ctx context.Context, mailboxPubkey string) (map[string]int, error) {
	db.logger.Debug("Getting email stats", zap.String("mailbox_pubkey", mailboxPubkey))

	query := `
		SELECT
			COUNT(*) FILTER (WHERE status = 'active') as total,
			COUNT(*) FILTER (WHERE read_at IS NULL AND direction = 'received' AND status = 'active') as unread,
			COUNT(*) FILTER (WHERE direction = 'sent' AND status = 'active') as sent,
			COUNT(*) FILTER (WHERE direction = 'received' AND status = 'active') as received,
			COUNT(*) FILTER (WHERE direction = 'draft') as drafts,
			COUNT(*) FILTER (WHERE status = 'spam') as spam,
			COUNT(*) FILTER (WHERE status = 'deleted') as trash
		FROM emails
		WHERE mailbox_pubkey = $1
	`

	var total, unread, sent, received, drafts, spam, trash int
	err := db.db.QueryRowContext(ctx, query, mailboxPubkey).Scan(
		&total, &unread, &sent, &received, &drafts, &spam, &trash,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to get email stats: %w", err)
	}

	return map[string]int{
		"total":    total,
		"unread":   unread,
		"sent":     sent,
		"received": received,
		"drafts":   drafts,
		"spam":     spam,
		"trash":    trash,
	}, nil
}

// ============================================================================
// Contact Operations
// ============================================================================

// ErrContactExists means the mailbox already has a live contact with that email.
var ErrContactExists = errors.New("contact already exists for this email")

// ErrContactNotFound means no live contact with that id belongs to the mailbox.
var ErrContactNotFound = errors.New("contact not found")

// CreateContact creates a new contact. A contact the mailbox deleted earlier
// is brought back with the new details (the unique key covers deleted rows).
func (db *PostgreSQL) CreateContact(ctx context.Context, contact *Contact) error {
	db.logger.Debug("Creating contact",
		zap.String("mailbox_pubkey", contact.MailboxPubkey))

	if contact.ID == "" {
		contact.ID = uuid.New().String()
	}

	query := `
		INSERT INTO contacts (id, mailbox_pubkey, email, name, npub, notes, organization, phone, always_encrypt, blocked)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (mailbox_pubkey, email) DO UPDATE
		SET name = EXCLUDED.name, npub = EXCLUDED.npub, notes = EXCLUDED.notes,
		    organization = EXCLUDED.organization, phone = EXCLUDED.phone,
		    always_encrypt = EXCLUDED.always_encrypt, blocked = EXCLUDED.blocked,
		    deleted_at = NULL, created_at = CURRENT_TIMESTAMP
		WHERE contacts.deleted_at IS NOT NULL
		RETURNING id, created_at, updated_at
	`

	err := db.db.QueryRowContext(ctx, query,
		contact.ID, contact.MailboxPubkey, contact.Email, contact.Name, contact.Npub,
		contact.Notes, contact.Organization, contact.Phone, contact.AlwaysEncrypt, contact.Blocked,
	).Scan(&contact.ID, &contact.CreatedAt, &contact.UpdatedAt)

	if err == sql.ErrNoRows {
		return ErrContactExists // conflict with a live contact: the WHERE skipped it
	}
	if err != nil {
		if isUniqueViolation(err) {
			return ErrContactExists
		}
		return fmt.Errorf("failed to create contact: %w", err)
	}

	db.logger.Info("Contact created", zap.String("id", contact.ID))
	return nil
}

// GetContact retrieves one of a mailbox's contacts by ID, or nil.
func (db *PostgreSQL) GetContact(ctx context.Context, mailboxPubkey, id string) (*Contact, error) {
	db.logger.Debug("Getting contact", zap.String("id", id))

	query := `
		SELECT id, mailbox_pubkey, email, name, npub, notes, organization, phone,
		       always_encrypt, blocked, created_at, updated_at, deleted_at
		FROM contacts
		WHERE id = $1 AND mailbox_pubkey = $2 AND deleted_at IS NULL
	`

	contact := &Contact{}
	err := db.db.QueryRowContext(ctx, query, id, mailboxPubkey).Scan(
		&contact.ID, &contact.MailboxPubkey, &contact.Email, &contact.Name, &contact.Npub,
		&contact.Notes, &contact.Organization, &contact.Phone,
		&contact.AlwaysEncrypt, &contact.Blocked, &contact.CreatedAt, &contact.UpdatedAt, &contact.DeletedAt,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get contact: %w", err)
	}

	return contact, nil
}

// GetContactByEmail retrieves a contact by email for a user
func (db *PostgreSQL) GetContactByEmail(ctx context.Context, mailboxPubkey, email string) (*Contact, error) {
	db.logger.Debug("Getting contact by email", zap.String("mailbox_pubkey", mailboxPubkey))

	query := `
		SELECT id, mailbox_pubkey, email, name, npub, notes, organization, phone,
		       always_encrypt, blocked, created_at, updated_at, deleted_at
		FROM contacts
		WHERE mailbox_pubkey = $1 AND email = $2 AND deleted_at IS NULL
	`

	contact := &Contact{}
	err := db.db.QueryRowContext(ctx, query, mailboxPubkey, email).Scan(
		&contact.ID, &contact.MailboxPubkey, &contact.Email, &contact.Name, &contact.Npub,
		&contact.Notes, &contact.Organization, &contact.Phone,
		&contact.AlwaysEncrypt, &contact.Blocked, &contact.CreatedAt, &contact.UpdatedAt, &contact.DeletedAt,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get contact by email: %w", err)
	}

	return contact, nil
}

// ListContacts lists contacts for a user
func (db *PostgreSQL) ListContacts(ctx context.Context, mailboxPubkey string, opts ListOptions) ([]*Contact, int, error) {
	db.logger.Debug("Listing contacts",
		zap.String("mailbox_pubkey", mailboxPubkey),
		zap.Int("limit", opts.Limit),
		zap.Int("offset", opts.Offset))

	// Count total
	var total int
	countQuery := `SELECT COUNT(*) FROM contacts WHERE mailbox_pubkey = $1 AND deleted_at IS NULL`
	if err := db.db.QueryRowContext(ctx, countQuery, mailboxPubkey).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count contacts: %w", err)
	}

	// Get paginated results
	orderDir := "ASC"
	if opts.OrderDesc {
		orderDir = "DESC"
	}
	orderBy := opts.OrderBy
	if orderBy == "" {
		orderBy = "name"
	}

	selectQuery := fmt.Sprintf(`
		SELECT id, mailbox_pubkey, email, name, npub, notes, organization, phone,
		       always_encrypt, blocked, created_at, updated_at, deleted_at
		FROM contacts
		WHERE mailbox_pubkey = $1 AND deleted_at IS NULL
		ORDER BY %s %s NULLS LAST
		LIMIT $2 OFFSET $3
	`, orderBy, orderDir)

	rows, err := db.db.QueryContext(ctx, selectQuery, mailboxPubkey, opts.Limit, opts.Offset)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list contacts: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var contacts []*Contact
	for rows.Next() {
		contact := &Contact{}
		err := rows.Scan(
			&contact.ID, &contact.MailboxPubkey, &contact.Email, &contact.Name, &contact.Npub,
			&contact.Notes, &contact.Organization, &contact.Phone,
			&contact.AlwaysEncrypt, &contact.Blocked, &contact.CreatedAt, &contact.UpdatedAt, &contact.DeletedAt,
		)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to scan contact: %w", err)
		}
		contacts = append(contacts, contact)
	}

	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("error iterating contacts: %w", err)
	}

	return contacts, total, nil
}

// SearchContacts searches contacts by name or email
func (db *PostgreSQL) SearchContacts(ctx context.Context, mailboxPubkey, query string, limit int) ([]*Contact, error) {
	db.logger.Debug("Searching contacts", zap.String("mailbox_pubkey", mailboxPubkey))

	if limit <= 0 {
		limit = 10
	}

	sqlQuery := `
		SELECT id, mailbox_pubkey, email, name, npub, notes, organization, phone,
		       always_encrypt, blocked, created_at, updated_at, deleted_at
		FROM contacts
		WHERE mailbox_pubkey = $1 AND deleted_at IS NULL
		  AND (name ILIKE $2 OR email ILIKE $2)
		ORDER BY name ASC NULLS LAST
		LIMIT $3
	`

	rows, err := db.db.QueryContext(ctx, sqlQuery, mailboxPubkey, "%"+query+"%", limit)
	if err != nil {
		return nil, fmt.Errorf("failed to search contacts: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var contacts []*Contact
	for rows.Next() {
		contact := &Contact{}
		err := rows.Scan(
			&contact.ID, &contact.MailboxPubkey, &contact.Email, &contact.Name, &contact.Npub,
			&contact.Notes, &contact.Organization, &contact.Phone,
			&contact.AlwaysEncrypt, &contact.Blocked, &contact.CreatedAt, &contact.UpdatedAt, &contact.DeletedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan contact: %w", err)
		}
		contacts = append(contacts, contact)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating contacts: %w", err)
	}

	return contacts, nil
}

// UpdateContact updates one of contact.MailboxPubkey's contacts.
func (db *PostgreSQL) UpdateContact(ctx context.Context, contact *Contact) error {
	db.logger.Debug("Updating contact", zap.String("id", contact.ID))

	query := `
		UPDATE contacts
		SET email = $2, name = $3, npub = $4, notes = $5, organization = $6,
		    phone = $7, always_encrypt = $8, blocked = $9
		WHERE id = $1 AND mailbox_pubkey = $10 AND deleted_at IS NULL
		RETURNING updated_at
	`

	err := db.db.QueryRowContext(ctx, query,
		contact.ID, contact.Email, contact.Name, contact.Npub, contact.Notes,
		contact.Organization, contact.Phone, contact.AlwaysEncrypt, contact.Blocked,
		contact.MailboxPubkey,
	).Scan(&contact.UpdatedAt)

	if err == sql.ErrNoRows {
		return ErrContactNotFound
	}
	if err != nil {
		if isUniqueViolation(err) {
			return ErrContactExists
		}
		return fmt.Errorf("failed to update contact: %w", err)
	}

	return nil
}

// DeleteContact soft-deletes one of a mailbox's contacts.
func (db *PostgreSQL) DeleteContact(ctx context.Context, mailboxPubkey, id string) error {
	db.logger.Debug("Deleting contact", zap.String("id", id))

	query := `UPDATE contacts SET deleted_at = CURRENT_TIMESTAMP WHERE id = $1 AND mailbox_pubkey = $2 AND deleted_at IS NULL`

	result, err := db.db.ExecContext(ctx, query, id, mailboxPubkey)
	if err != nil {
		return fmt.Errorf("failed to delete contact: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return ErrContactNotFound
	}

	db.logger.Info("Contact deleted", zap.String("id", id))
	return nil
}

// ============================================================================
// Attachment Operations
// ============================================================================

// CreateAttachment creates a new attachment
func (db *PostgreSQL) CreateAttachment(ctx context.Context, attachment *Attachment) error {
	if attachment.ID == "" {
		attachment.ID = uuid.New().String()
	}
	db.logger.Debug("Creating attachment",
		zap.String("email_id", attachment.EmailID),
		zap.String("attachment_id", attachment.ID))

	query := `
		INSERT INTO attachments (id, email_id, filename, content_type, size_bytes, blossom_sha256, blossom_url, blob_key)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING created_at
	`

	err := db.db.QueryRowContext(ctx, query,
		attachment.ID, attachment.EmailID, attachment.Filename, attachment.ContentType,
		attachment.SizeBytes, attachment.BlossomSHA256, attachment.BlossomURL, attachment.BlobKey,
	).Scan(&attachment.CreatedAt)

	if err != nil {
		return fmt.Errorf("failed to create attachment: %w", err)
	}

	return nil
}

// GetAttachmentsByEmail retrieves all attachments for an email
func (db *PostgreSQL) GetAttachmentsByEmail(ctx context.Context, emailID string) ([]*Attachment, error) {
	db.logger.Debug("Getting attachments for email", zap.String("email_id", emailID))

	query := `
		SELECT id, email_id, filename, content_type, size_bytes, blossom_sha256, blossom_url, blob_key, created_at
		FROM attachments
		WHERE email_id = $1
		ORDER BY created_at
	`

	rows, err := db.db.QueryContext(ctx, query, emailID)
	if err != nil {
		return nil, fmt.Errorf("failed to get attachments: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var attachments []*Attachment
	for rows.Next() {
		att := &Attachment{}
		err := rows.Scan(
			&att.ID, &att.EmailID, &att.Filename, &att.ContentType,
			&att.SizeBytes, &att.BlossomSHA256, &att.BlossomURL, &att.BlobKey, &att.CreatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan attachment: %w", err)
		}
		attachments = append(attachments, att)
	}

	return attachments, nil
}

// ============================================================================
// NIP-05 Cache Operations
// ============================================================================

// CacheNIP05 caches a NIP-05 lookup result
func (db *PostgreSQL) CacheNIP05(ctx context.Context, email string, npub *string, ttl time.Duration) error {
	db.logger.Debug("Caching NIP-05 lookup")

	valid := npub != nil

	// expires_at is a timestamp WITHOUT time zone compared against
	// CURRENT_TIMESTAMP, so it is computed from the database's own clock. A Go
	// time.Now() here is stored as local wall-clock time and, with the process
	// in UTC-4 and the database in UTC, a 1h entry was already expired.
	query := `
		INSERT INTO nip05_cache (id, email, npub, expires_at, valid)
		VALUES ($1, $2, $3, CURRENT_TIMESTAMP + make_interval(secs => $4), $5)
		ON CONFLICT (email) DO UPDATE
		SET npub = $3, cached_at = CURRENT_TIMESTAMP, expires_at = CURRENT_TIMESTAMP + make_interval(secs => $4), valid = $5
	`

	_, err := db.db.ExecContext(ctx, query, uuid.New().String(), email, npub, ttl.Seconds(), valid)
	if err != nil {
		return fmt.Errorf("failed to cache NIP-05: %w", err)
	}

	return nil
}

// GetCachedNIP05 retrieves a cached NIP-05 lookup
func (db *PostgreSQL) GetCachedNIP05(ctx context.Context, email string) (*NIP05CacheEntry, error) {
	db.logger.Debug("Getting cached NIP-05")

	query := `
		SELECT id, email, npub, cached_at, expires_at, valid
		FROM nip05_cache
		WHERE email = $1 AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
	`

	entry := &NIP05CacheEntry{}
	err := db.db.QueryRowContext(ctx, query, email).Scan(
		&entry.ID, &entry.Email, &entry.Npub, &entry.CachedAt, &entry.ExpiresAt, &entry.Valid,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get cached NIP-05: %w", err)
	}

	return entry, nil
}

// ============================================================================
// Audit Log Operations
// ============================================================================

// LogAuditEvent logs an audit event
func (db *PostgreSQL) LogAuditEvent(ctx context.Context, entry *AuditLogEntry) error {
	if entry.ID == "" {
		entry.ID = uuid.New().String()
	}

	query := `
		INSERT INTO audit_log (id, mailbox_pubkey, action, resource_type, resource_id, details, ip_address, user_agent)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`

	var detailsJSON []byte
	if entry.Details != nil {
		var err error
		detailsJSON, err = encodeJSON(entry.Details)
		if err != nil {
			return fmt.Errorf("failed to encode audit details: %w", err)
		}
	}

	_, err := db.db.ExecContext(ctx, query,
		entry.ID, entry.MailboxPubkey, entry.Action, entry.ResourceType, entry.ResourceID,
		detailsJSON, entry.IPAddress, entry.UserAgent,
	)
	if err != nil {
		return fmt.Errorf("failed to log audit event: %w", err)
	}

	return nil
}

// ============================================================================
// Migrations
// ============================================================================

// Migrate applies the service's own schema (see migrate.go): builds it on an
// empty database, adopts a verified existing one, applies any numbered
// migration not yet recorded, all in one locked transaction.
//
// Until 2026-10 this only CHECKED the schema and migrations were applied by
// hand. That is how 012_threading.sql shipped alongside code that SELECTs
// in_reply_to and was never applied: the service started, claimed migrations
// were complete, and failed every list request in production with
// `pq: column "in_reply_to" does not exist`. It is also how production ended
// up without 010 and 011 while running code that uses them. Applying the schema
// here removes the human step; refusing to adopt an incomplete schema keeps the
// loud failure for anything the migrator cannot safely fix.
func (db *PostgreSQL) Migrate(ctx context.Context) error {
	db.logger.Info("Running database migrations")
	m, err := NewMigrator(db.db, configs.SQL, db.logger)
	if err != nil {
		return err
	}
	if err := m.Run(ctx); err != nil {
		return err
	}
	db.logger.Info("Database migrations complete")
	return nil
}

// ============================================================================
// Mailbox Preferences
// ============================================================================

// GetPreferredEncryptionMode returns the mailbox owner's default encryption
// mode for new sends, or "" when they have expressed no preference.
//
// "" and a mode equal to today's service default are deliberately NOT the same
// thing: if the default changes, an explicit choice must survive it.
func (db *PostgreSQL) GetPreferredEncryptionMode(ctx context.Context, pubkey string) (string, error) {
	var mode sql.NullString
	err := db.db.QueryRowContext(ctx,
		`SELECT preferred_encryption_mode FROM email.mailboxes WHERE pubkey = $1`,
		pubkey,
	).Scan(&mode)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("failed to read encryption preference: %w", err)
	}
	if !mode.Valid {
		return "", nil
	}
	return mode.String, nil
}

// SetPreferredEncryptionMode records the mailbox owner's default encryption
// mode. The mailbox row is created if this is their first preference, so the
// setting works before any mail has been sent or received.
func (db *PostgreSQL) SetPreferredEncryptionMode(ctx context.Context, pubkey, mode string) error {
	res, err := db.db.ExecContext(ctx,
		`UPDATE email.mailboxes SET preferred_encryption_mode = $2, updated_at = NOW() WHERE pubkey = $1`,
		pubkey, mode,
	)
	if err != nil {
		return fmt.Errorf("failed to save encryption preference: %w", err)
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		if _, err := db.EnsureMailbox(ctx, pubkey); err != nil {
			return fmt.Errorf("failed to create mailbox for preference: %w", err)
		}
		if _, err := db.db.ExecContext(ctx,
			`UPDATE email.mailboxes SET preferred_encryption_mode = $2, updated_at = NOW() WHERE pubkey = $1`,
			pubkey, mode,
		); err != nil {
			return fmt.Errorf("failed to save encryption preference: %w", err)
		}
	}
	return nil
}

// ============================================================================
// Helper Functions
// ============================================================================

// isUniqueViolation checks if an error is a PostgreSQL unique constraint violation
func isUniqueViolation(err error) bool {
	if pqErr, ok := err.(*pq.Error); ok {
		return pqErr.Code == "23505" // unique_violation
	}
	return false
}

// encodeJSON encodes a value to JSON bytes
func encodeJSON(v interface{}) ([]byte, error) {
	if v == nil {
		return nil, nil
	}
	return json.Marshal(v)
}

// ============================================================================
// Address Operations (uses cloistr-me's 'addresses' table)
// ============================================================================
//
// NOTE: Address mappings (npub <-> email) are owned by cloistr-me.
// cloistr-email queries the shared 'addresses' table directly.
// Both services use the same PostgreSQL database.
//
// Mail names only the columns it decides by (addressColumns): the database
// login needs no right to any other. Ask for the right on production BEFORE
// adding one here.

// Address represents an address record from cloistr-me's addresses table
type Address struct {
	ID        int64
	Username  string // local part (alice)
	Domain    string // domain (cloistr.xyz)
	Pubkey    string // hex npub
	Active    bool
	Verified  bool
	IsPrimary bool // the canonical send-from address for this pubkey
}

const addressColumns = `id, username, domain, pubkey, active, verified, COALESCE(is_primary, false)`

// scanAddress reads one row of addressColumns.
func scanAddress(row interface{ Scan(...any) error }) (*Address, error) {
	a := &Address{}
	if err := row.Scan(&a.ID, &a.Username, &a.Domain, &a.Pubkey, &a.Active, &a.Verified, &a.IsPrimary); err != nil {
		return nil, err
	}
	return a, nil
}

// Email returns the full email address (username@domain)
func (a *Address) Email() string {
	return a.Username + "@" + a.Domain
}

// GetAddressByPubkey retrieves an address by pubkey (npub)
func (db *PostgreSQL) GetAddressByPubkey(ctx context.Context, pubkey string) (*Address, error) {
	db.logger.Debug("Getting address by pubkey", zap.String("pubkey", pubkey))

	query := `
		SELECT ` + addressColumns + `
		FROM addresses
		WHERE pubkey = $1 AND active = true
		ORDER BY is_primary DESC NULLS LAST, id ASC
		LIMIT 1
	`

	addr, err := scanAddress(db.db.QueryRowContext(ctx, query, pubkey))

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get address by pubkey: %w", err)
	}

	return addr, nil
}

// GetAddressByEmail retrieves an address by email (username@domain)
func (db *PostgreSQL) GetAddressByEmail(ctx context.Context, email string) (*Address, error) {
	db.logger.Debug("Getting address by email")

	// Parse email into username and domain
	parts := strings.SplitN(strings.ToLower(email), "@", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid email format: %s", email)
	}
	username, domain := parts[0], parts[1]

	query := `
		SELECT ` + addressColumns + `
		FROM addresses
		WHERE username = $1 AND domain = $2 AND active = true
	`

	addr, err := scanAddress(db.db.QueryRowContext(ctx, query, username, domain))

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get address by email: %w", err)
	}

	return addr, nil
}

// UsernameExists checks if a username is already taken for a given domain
func (db *PostgreSQL) UsernameExists(ctx context.Context, username, domain string) (bool, error) {
	db.logger.Debug("Checking username existence",
		zap.String("domain", domain))

	query := `SELECT EXISTS(SELECT 1 FROM addresses WHERE username = $1 AND domain = $2)`

	var exists bool
	err := db.db.QueryRowContext(ctx, query, strings.ToLower(username), strings.ToLower(domain)).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("failed to check username existence: %w", err)
	}

	return exists, nil
}

// Domain is a served mail domain with its own DKIM keypair (multi-domain / BYO).
type Domain struct {
	ID             string
	Domain         string
	DKIMSelector   string
	DKIMPrivateKey *string
	Verified       bool
	Active         bool
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// ListActiveDomains returns all active served domains.
func (db *PostgreSQL) ListActiveDomains(ctx context.Context) ([]*Domain, error) {
	rows, err := db.db.QueryContext(ctx, `
		SELECT id, domain, dkim_selector, dkim_private_key, verified, active, created_at, updated_at
		FROM domains WHERE active = TRUE ORDER BY domain
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to list domains: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []*Domain
	for rows.Next() {
		d := &Domain{}
		if err := rows.Scan(&d.ID, &d.Domain, &d.DKIMSelector, &d.DKIMPrivateKey,
			&d.Verified, &d.Active, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan domain: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListAllDomains returns every served domain regardless of active/verified
// state — for the admin view, which must show pending and deactivated domains.
func (db *PostgreSQL) ListAllDomains(ctx context.Context) ([]*Domain, error) {
	rows, err := db.db.QueryContext(ctx, `
		SELECT id, domain, dkim_selector, dkim_private_key, verified, active, created_at, updated_at
		FROM domains ORDER BY domain
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to list all domains: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []*Domain
	for rows.Next() {
		d := &Domain{}
		if err := rows.Scan(&d.ID, &d.Domain, &d.DKIMSelector, &d.DKIMPrivateKey,
			&d.Verified, &d.Active, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan domain: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetDomain returns a single served domain by name, or nil if absent.
func (db *PostgreSQL) GetDomain(ctx context.Context, domain string) (*Domain, error) {
	d := &Domain{}
	err := db.db.QueryRowContext(ctx, `
		SELECT id, domain, dkim_selector, dkim_private_key, verified, active, created_at, updated_at
		FROM domains WHERE domain = $1
	`, strings.ToLower(domain)).Scan(&d.ID, &d.Domain, &d.DKIMSelector, &d.DKIMPrivateKey,
		&d.Verified, &d.Active, &d.CreatedAt, &d.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get domain: %w", err)
	}
	return d, nil
}

// DeleteDomain removes a served domain by name. Hard delete — the domains
// table has no soft-delete column, and callers refresh the signer registry
// afterward. Returns nil even if the domain did not exist.
func (db *PostgreSQL) DeleteDomain(ctx context.Context, domain string) error {
	_, err := db.db.ExecContext(ctx, `DELETE FROM domains WHERE domain = $1`, strings.ToLower(domain))
	if err != nil {
		return fmt.Errorf("failed to delete domain: %w", err)
	}
	return nil
}

// UpsertDomain inserts or updates a served domain by name.
func (db *PostgreSQL) UpsertDomain(ctx context.Context, d *Domain) error {
	if d.DKIMSelector == "" {
		d.DKIMSelector = "mail"
	}
	err := db.db.QueryRowContext(ctx, `
		INSERT INTO domains (domain, dkim_selector, dkim_private_key, verified, active)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (domain) DO UPDATE SET
			dkim_selector = EXCLUDED.dkim_selector,
			dkim_private_key = EXCLUDED.dkim_private_key,
			verified = EXCLUDED.verified,
			active = EXCLUDED.active,
			updated_at = NOW()
		RETURNING id, created_at, updated_at
	`, strings.ToLower(d.Domain), d.DKIMSelector, d.DKIMPrivateKey, d.Verified, d.Active).
		Scan(&d.ID, &d.CreatedAt, &d.UpdatedAt)
	if err != nil {
		return fmt.Errorf("failed to upsert domain: %w", err)
	}
	return nil
}

// GetAddressesByPubkey returns every ACTIVE address owned by pubkey, primary
// first. With the N-addresses-per-pubkey model these are all valid delivery
// routes into the one mailbox, and all valid send-from identities.
func (db *PostgreSQL) GetAddressesByPubkey(ctx context.Context, pubkey string) ([]*Address, error) {
	db.logger.Debug("Getting all addresses by pubkey", zap.String("pubkey", pubkey))

	query := `
		SELECT ` + addressColumns + `
		FROM addresses
		WHERE pubkey = $1 AND active = true
		ORDER BY is_primary DESC NULLS LAST, id ASC
	`

	rows, err := db.db.QueryContext(ctx, query, pubkey)
	if err != nil {
		return nil, fmt.Errorf("failed to list addresses by pubkey: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var addrs []*Address
	for rows.Next() {
		addr, err := scanAddress(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan address: %w", err)
		}
		addrs = append(addrs, addr)
	}

	return addrs, rows.Err()
}

// ============================================================================
// Thread operations (migration 015)
// ============================================================================

// backfillRow threads one stored message. If Postgres refuses the message's own
// values, it becomes a conversation of its own, so that one bad message cannot
// keep the rest of the mailbox from being threaded. Any other error (a lost
// connection, a deadlock) is returned, and the next run tries again.
func backfillRow(ctx context.Context, tx *sql.Tx, e *Email) error {
	if _, err := tx.ExecContext(ctx, `SAVEPOINT backfill_row`); err != nil {
		return fmt.Errorf("backfill: savepoint: %w", err)
	}
	err := func() error {
		if _, err := tx.ExecContext(ctx, `
			UPDATE emails
			SET message_id_norm = NULLIF($1, ''), ref_ids_norm = $2
			WHERE id = $3 AND thread_id IS NULL
		`, e.MessageIDNorm, pq.Array(e.RefIDsNorm), e.ID); err != nil {
			return fmt.Errorf("backfill: update norm fields: %w", err)
		}
		if err := threadEmailTx(ctx, tx, e); err != nil {
			return fmt.Errorf("backfill: thread email: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE emails SET thread_id = $1::uuid WHERE id = $2`, e.ThreadID, e.ID); err != nil {
			return fmt.Errorf("backfill: update thread_id: %w", err)
		}
		return nil
	}()
	var pqErr *pq.Error
	// Class 22: data exception. Class 54: a limit exceeded, e.g. an index entry.
	if errors.As(err, &pqErr) && (pqErr.Code.Class() == "22" || pqErr.Code.Class() == "54") {
		if _, err := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT backfill_row`); err != nil {
			return fmt.Errorf("backfill: rollback row: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE emails SET thread_id = id WHERE id = $1`, e.ID); err != nil {
			return fmt.Errorf("backfill: solo thread: %w", err)
		}
		err = nil
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `RELEASE SAVEPOINT backfill_row`); err != nil {
		return fmt.Errorf("backfill: release savepoint: %w", err)
	}
	return nil
}

// backfillLockKey is a session-level advisory lock key used by BackfillThreads
// to ensure only one replica runs the backfill at a time.
const backfillLockKey int64 = 0x636c6f697374720A // "cloistr" + 0x0A

// BackfillThreads fills thread_id, message_id_norm, and ref_ids_norm for
// every row that has thread_id IS NULL (i.e. stored before migration 015).
// It is idempotent: running it again after it finishes is a no-op.
//
// Only one replica runs at a time: the function tries to acquire a
// session-level advisory lock. If it cannot (another replica holds it), it
// returns nil immediately. The lock is released when the function returns.
//
// Messages are processed oldest-first in batches of 500 to bound the
// transaction size. The count of processed rows is logged; individual ids
// and addresses are never logged.
func (db *PostgreSQL) BackfillThreads(ctx context.Context) error {
	// A session-level lock persists across the many transactions this
	// function opens, so it must be taken and released on ONE connection:
	// through the pool, the unlock can land on another connection, fail
	// silently, and leave the lock held on a pooled connection so that every
	// later backfill on every replica skips.
	conn, err := db.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("backfill: reserve connection: %w", err)
	}
	defer func() { _ = conn.Close() }()

	var acquired bool
	if err := conn.QueryRowContext(ctx,
		`SELECT pg_try_advisory_lock($1)`, backfillLockKey,
	).Scan(&acquired); err != nil {
		return fmt.Errorf("backfill: acquire advisory lock: %w", err)
	}
	if !acquired {
		db.logger.Debug("thread backfill: another replica is running it, skipping")
		return nil
	}
	defer func() {
		var released bool
		if err := conn.QueryRowContext(context.Background(),
			`SELECT pg_advisory_unlock($1)`, backfillLockKey,
		).Scan(&released); err != nil || !released {
			db.logger.Warn("thread backfill: failed to release advisory lock", zap.Error(err))
		}
	}()

	db.logger.Debug("thread backfill: starting")
	const batchSize = 500
	totalProcessed := 0

	for {
		// Fetch a batch of rows that need threading.
		type row struct {
			id            string
			mailboxPubkey string
			messageID     sql.NullString
			inReplyTo     sql.NullString
			references    sql.NullString
		}
		rows, err := db.db.QueryContext(ctx, `
			SELECT id, mailbox_pubkey, message_id, in_reply_to, references_header
			FROM emails
			WHERE thread_id IS NULL
			ORDER BY created_at ASC
			LIMIT $1
		`, batchSize)
		if err != nil {
			return fmt.Errorf("backfill: fetch batch: %w", err)
		}

		var batch []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.mailboxPubkey, &r.messageID, &r.inReplyTo, &r.references); err != nil {
				_ = rows.Close()
				return fmt.Errorf("backfill: scan row: %w", err)
			}
			batch = append(batch, r)
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("backfill: rows error: %w", err)
		}

		if len(batch) == 0 {
			break
		}

		// Group batch by mailbox so we lock each mailbox only once per batch.
		byMailbox := map[string][]row{}
		for _, r := range batch {
			byMailbox[r.mailboxPubkey] = append(byMailbox[r.mailboxPubkey], r)
		}

		for mailbox, mbRows := range byMailbox {
			tx, err := db.db.BeginTx(ctx, nil)
			if err != nil {
				return fmt.Errorf("backfill: begin tx: %w", err)
			}
			if _, err := tx.ExecContext(ctx,
				`SELECT pg_advisory_xact_lock(hashtext($1)::bigint)`, mailbox,
			); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("backfill: acquire mailbox lock: %w", err)
			}

			for _, r := range mbRows {
				// Reconstruct the Email fields needed by threadEmailTx.
				var msgID *string
				if r.messageID.Valid {
					msgID = &r.messageID.String
				}
				var inRT *string
				if r.inReplyTo.Valid {
					inRT = &r.inReplyTo.String
				}
				var refs *string
				if r.references.Valid {
					refs = &r.references.String
				}

				e := &Email{
					ID:            r.id,
					MailboxPubkey: mailbox,
					MessageID:     msgID,
					InReplyTo:     inRT,
					References:    refs,
				}
				e.MessageIDNorm = normMessageID(func() string {
					if msgID != nil {
						return *msgID
					}
					return ""
				}())
				e.RefIDsNorm = collectRefIDsNorm(inRT, refs)

				if err := backfillRow(ctx, tx, e); err != nil {
					_ = tx.Rollback()
					return err
				}
			}

			if err := tx.Commit(); err != nil {
				return fmt.Errorf("backfill: commit: %w", err)
			}
		}

		totalProcessed += len(batch)
		if len(batch) < batchSize {
			break
		}
	}

	if totalProcessed > 0 {
		db.logger.Info("thread backfill: complete", zap.Int("processed", totalProcessed))
	}
	return nil
}

// scanEmail scans one row from a SELECT that includes the standard thread columns.
// Columns expected (in order after the last non-thread column):
//
//	has_attachments, coalesce(thread_id), coalesce(message_id_norm),
//	coalesce(ref_ids_norm), sender_check
func scanEmailWithThread(email *Email, labels *pq.StringArray, refIDsNorm *pq.StringArray, threadID *string, rows interface {
	Scan(...interface{}) error
}) error {
	return rows.Scan(
		&email.ID, &email.MailboxPubkey, &email.MessageID, &email.FromAddress, &email.ToAddress,
		&email.CC, &email.BCC, &email.Subject, &email.Body, &email.HTMLBody,
		&email.IsEncrypted, &email.EncryptionNonce, &email.EncryptionMode, &email.SenderNpub, &email.RecipientNpub,
		&email.Direction, &email.Status, &email.ReadAt,
		&email.Folder, labels, &email.InReplyTo, &email.References,
		&email.NostrVerified, &email.NostrVerificationError, &email.NostrVerifiedAt,
		&email.CreatedAt, &email.UpdatedAt, &email.DeletedAt,
		&email.HasAttachments, threadID, &email.MessageIDNorm, refIDsNorm, &email.SenderCheck, &email.ToList,
	)
}

const threadEmailSelectCols = `
	id, mailbox_pubkey, message_id, from_address, to_address, cc, bcc,
	subject, body, html_body, is_encrypted, encryption_nonce, encryption_mode,
	sender_npub, recipient_npub, direction, status, read_at,
	folder, labels, in_reply_to, references_header,
	nostr_verified, nostr_verification_error, nostr_verified_at,
	created_at, updated_at, deleted_at,
	EXISTS (SELECT 1 FROM attachments a WHERE a.email_id = emails.id) AS has_attachments,
	COALESCE(thread_id::text, id::text),
	COALESCE(message_id_norm, ''),
	COALESCE(ref_ids_norm, ARRAY[]::text[]),
	sender_check, to_list
`

// GetThreadMessages returns all messages in a thread for the given mailbox,
// sent and received, oldest first. thread_id must be a UUID string; the
// caller is responsible for validating it.
func (db *PostgreSQL) GetThreadMessages(ctx context.Context, mailboxPubkey, threadID string) ([]*Email, error) {
	query := fmt.Sprintf(`
		SELECT %s
		FROM emails
		WHERE mailbox_pubkey = $1
		  AND (thread_id = $2::uuid OR (thread_id IS NULL AND id = $2::uuid))
		  AND deleted_at IS NULL
		ORDER BY created_at ASC
	`, threadEmailSelectCols)

	rows, err := db.db.QueryContext(ctx, query, mailboxPubkey, threadID)
	if err != nil {
		return nil, fmt.Errorf("failed to get thread messages: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var emails []*Email
	for rows.Next() {
		email := &Email{}
		var labels pq.StringArray
		var refIDsNorm pq.StringArray
		var tid string
		if err := scanEmailWithThread(email, &labels, &refIDsNorm, &tid, rows); err != nil {
			return nil, fmt.Errorf("failed to scan thread message: %w", err)
		}
		email.Labels = labels
		email.RefIDsNorm = refIDsNorm
		email.ThreadID = &tid
		emails = append(emails, email)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating thread messages: %w", err)
	}
	return emails, nil
}

// ListThreads returns one ThreadSummary per conversation that has at least one
// message in the given folder. Paging and sort are by the newest message in
// the thread's folder scope. The total is the number of distinct threads.
func (db *PostgreSQL) ListThreads(ctx context.Context, mailboxPubkey string, filter *EmailFilter, opts ListOptions) ([]ThreadSummary, int, error) {
	// Build the WHERE clause for the base scope (folder + other filters).
	baseWhere := `mailbox_pubkey = $1 AND deleted_at IS NULL`
	args := []interface{}{mailboxPubkey}
	argCount := 1

	// Apply the full filter set (same clauses as ListEmails) so search, labels,
	// unread, etc. work on the thread list too.
	baseWhere, args, argCount = appendEmailFilter(baseWhere, args, argCount, filter)

	// Count distinct threads in the folder scope.
	countQ := fmt.Sprintf(`
		SELECT COUNT(DISTINCT COALESCE(thread_id::text, id::text))
		FROM emails
		WHERE %s
	`, baseWhere)
	var total int
	if err := db.db.QueryRowContext(ctx, countQ, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("list threads count: %w", err)
	}

	// For each thread, pick the newest message (by folder scope) for display,
	// and compute counts across the WHOLE mailbox thread (not just this folder).
	//
	// CTE approach:
	//   ranked  – newest message per thread in the folder scope
	//   counts  – message_count and unread_count across the whole mailbox thread
	//   parts   – up to 3 participants (distinct from_address newest first)
	listQ := fmt.Sprintf(`
		WITH scope AS (
			SELECT *, COALESCE(thread_id::text, id::text) AS tid
			FROM emails
			WHERE %s
		),
		ranked AS (
			SELECT *,
			       ROW_NUMBER() OVER (PARTITION BY tid ORDER BY created_at DESC) AS rn
			FROM scope
		),
		counts AS (
			SELECT COALESCE(thread_id::text, id::text) AS tid,
			       COUNT(*) AS message_count,
			       COUNT(*) FILTER (WHERE read_at IS NULL AND direction = 'received') AS unread_count
			FROM emails
			WHERE mailbox_pubkey = $1 AND deleted_at IS NULL
			GROUP BY COALESCE(thread_id::text, id::text)
		)
		SELECT r.id, r.tid, r.from_address, COALESCE(r.to_list, r.to_address), r.subject, r.folder,
		       r.created_at, r.read_at, r.is_encrypted, r.sender_check,
		       r.labels, r.nostr_verified,
		       EXISTS (SELECT 1 FROM attachments a WHERE a.email_id = r.id),
		       c.message_count, c.unread_count
		FROM ranked r
		JOIN counts c ON c.tid = r.tid
		WHERE r.rn = 1
		ORDER BY r.created_at DESC
		LIMIT $%d OFFSET $%d
	`, baseWhere, argCount+1, argCount+2)

	listArgs := append(args, opts.Limit, opts.Offset)
	rows, err := db.db.QueryContext(ctx, listQ, listArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("list threads query: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var summaries []ThreadSummary
	for rows.Next() {
		var s ThreadSummary
		var labels pq.StringArray
		if err := rows.Scan(
			&s.ID, &s.ThreadID, &s.FromAddress, &s.To, &s.Subject, &s.Folder,
			&s.CreatedAt, &s.ReadAt, &s.IsEncrypted, &s.SenderCheck,
			&labels, &s.NostrVerified,
			&s.HasAttachments,
			&s.MessageCount, &s.UnreadCount,
		); err != nil {
			return nil, 0, fmt.Errorf("list threads scan: %w", err)
		}
		s.Labels = labels
		summaries = append(summaries, s)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("list threads rows: %w", err)
	}

	// Fetch up to 3 participants per thread (distinct from_address, newest
	// first). Do this in a single query for all threads.
	if len(summaries) > 0 {
		threadIDs := make([]string, len(summaries))
		for i, s := range summaries {
			threadIDs[i] = s.ThreadID
		}
		partQ := `
			SELECT COALESCE(thread_id::text, id::text) AS tid, from_address, MAX(created_at) AS latest
			FROM emails
			WHERE mailbox_pubkey = $1
			  AND deleted_at IS NULL
			  AND COALESCE(thread_id::text, id::text) = ANY($2)
			GROUP BY COALESCE(thread_id::text, id::text), from_address
			ORDER BY COALESCE(thread_id::text, id::text), MAX(created_at) DESC
		`
		prows, err := db.db.QueryContext(ctx, partQ, mailboxPubkey, pq.Array(threadIDs))
		if err != nil {
			return nil, 0, fmt.Errorf("list threads participants: %w", err)
		}
		defer func() { _ = prows.Close() }()

		partsByThread := map[string][]string{}
		for prows.Next() {
			var tid, addr string
			var latest time.Time
			if err := prows.Scan(&tid, &addr, &latest); err != nil {
				return nil, 0, fmt.Errorf("list threads participants scan: %w", err)
			}
			if len(partsByThread[tid]) < 3 {
				partsByThread[tid] = append(partsByThread[tid], addr)
			}
		}
		if err := prows.Err(); err != nil {
			return nil, 0, fmt.Errorf("list threads participants rows: %w", err)
		}
		for i := range summaries {
			summaries[i].Participants = partsByThread[summaries[i].ThreadID]
		}
	}

	return summaries, total, nil
}

// MarkThreadRead marks all received messages in a thread as read.
func (db *PostgreSQL) MarkThreadRead(ctx context.Context, mailboxPubkey, threadID string) error {
	_, err := db.db.ExecContext(ctx, `
		UPDATE emails
		SET read_at = CURRENT_TIMESTAMP
		WHERE mailbox_pubkey = $1
		  AND (thread_id = $2::uuid OR (thread_id IS NULL AND id = $2::uuid))
		  AND direction = 'received'
		  AND read_at IS NULL
		  AND deleted_at IS NULL
	`, mailboxPubkey, threadID)
	if err != nil {
		return fmt.Errorf("mark thread read: %w", err)
	}
	return nil
}

// ThreadExists reports whether the mailbox holds any undeleted message of
// the thread. Thread actions use it to answer 404 for a thread that is not
// the caller's, instead of a silent no-op that looks like success.
func (db *PostgreSQL) ThreadExists(ctx context.Context, mailboxPubkey, threadID string) (bool, error) {
	var exists bool
	err := db.db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM emails
			WHERE mailbox_pubkey = $1
			  AND (thread_id = $2::uuid OR (thread_id IS NULL AND id = $2::uuid))
			  AND deleted_at IS NULL
		)
	`, mailboxPubkey, threadID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("thread exists: %w", err)
	}
	return exists, nil
}

// MarkThreadUnread clears read_at for the received messages of a thread;
// like MarkThreadRead it leaves sent mail and drafts alone.
func (db *PostgreSQL) MarkThreadUnread(ctx context.Context, mailboxPubkey, threadID string) error {
	_, err := db.db.ExecContext(ctx, `
		UPDATE emails
		SET read_at = NULL
		WHERE mailbox_pubkey = $1
		  AND (thread_id = $2::uuid OR (thread_id IS NULL AND id = $2::uuid))
		  AND direction = 'received'
		  AND deleted_at IS NULL
	`, mailboxPubkey, threadID)
	if err != nil {
		return fmt.Errorf("mark thread unread: %w", err)
	}
	return nil
}

// ArchiveThread moves a thread's messages to the Archive folder. A draft
// reply stays in Drafts: archiving the conversation must not hide it.
func (db *PostgreSQL) ArchiveThread(ctx context.Context, mailboxPubkey, threadID string) error {
	_, err := db.db.ExecContext(ctx, `
		UPDATE emails
		SET folder = 'Archive', status = 'archived'
		WHERE mailbox_pubkey = $1
		  AND (thread_id = $2::uuid OR (thread_id IS NULL AND id = $2::uuid))
		  AND direction <> 'draft'
		  AND deleted_at IS NULL
	`, mailboxPubkey, threadID)
	if err != nil {
		return fmt.Errorf("archive thread: %w", err)
	}
	return nil
}

// DeleteThread soft-deletes the named messages of a thread and returns how many
// others it still holds. The caller names what the user saw: a message can
// arrive while they decide. As in ArchiveThread, a draft reply is kept, unless
// there is nothing else in the thread; it does not count as left.
func (db *PostgreSQL) DeleteThread(ctx context.Context, mailboxPubkey, threadID string, ids []string) (left int, err error) {
	err = db.db.QueryRowContext(ctx, `
		WITH thread AS (
			SELECT id, direction = 'draft' AS draft FROM emails
			WHERE mailbox_pubkey = $1
			  AND (thread_id = $2::uuid OR (thread_id IS NULL AND id = $2::uuid))
			  AND deleted_at IS NULL
		), gone AS (
			UPDATE emails
			SET deleted_at = CURRENT_TIMESTAMP, status = 'deleted'
			WHERE id = ANY($3::uuid[])
			  AND id IN (SELECT id FROM thread
			             WHERE NOT draft OR NOT EXISTS (SELECT 1 FROM thread WHERE NOT draft))
		)
		SELECT count(*) FROM thread WHERE NOT draft AND id <> ALL($3::uuid[])
	`, mailboxPubkey, threadID, pq.Array(ids)).Scan(&left)
	if err != nil {
		return 0, fmt.Errorf("delete thread: %w", err)
	}
	if _, err := db.db.ExecContext(ctx, `
		DELETE FROM emails
		WHERE id = ANY($1::uuid[]) AND mailbox_pubkey = $2 AND direction = 'draft' AND deleted_at IS NOT NULL
	`, pq.Array(ids), mailboxPubkey); err != nil {
		return 0, fmt.Errorf("delete draft: %w", err)
	}
	return left, nil
}
