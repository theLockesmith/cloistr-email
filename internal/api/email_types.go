package api

import (
	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/encryption"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/transport"
)

// EncryptionModeRequest represents the encryption mode from API requests
type EncryptionModeRequest string

const (
	// EncryptionModeNone - no encryption requested
	EncryptionModeNone EncryptionModeRequest = "none"

	// EncryptionModeServer - server-side encryption via NIP-46
	// Server uses the user's bunker to encrypt the message
	EncryptionModeServer EncryptionModeRequest = "server"

	// EncryptionModeClient - client-side encryption via NIP-07
	// Client sends pre-encrypted ciphertext, server stores it as-is
	EncryptionModeClient EncryptionModeRequest = "client"
)

// SendEmailRequestV2 is the enhanced request body for sending email.
// Supports both NIP-46 (server-side) and NIP-07 (client-side) encryption.
type SendEmailRequestV2 struct {
	// SendID is the page's own id for this message (a UUID), the same for every
	// attempt. A message whose id is known is not sent again. Optional: pages
	// from before it do not have one.
	SendID string `json:"send_id,omitempty"`

	// From selects which of the sender's owned addresses to send as
	// (optional). Any active alias the authenticated pubkey owns is allowed;
	// empty means use their primary address.
	From string `json:"from,omitempty"`

	// To is the recipient's email address (required)
	To []string `json:"to"`

	// CC recipients (optional)
	CC []string `json:"cc,omitempty"`

	// BCC recipients (optional)
	BCC []string `json:"bcc,omitempty"`

	// Subject line (required)
	Subject string `json:"subject"`

	// Body is the email body (required for unencrypted or server-encrypted)
	// If EncryptionMode is "client", this should be empty
	Body string `json:"body,omitempty"`

	// HTMLBody is an optional HTML version of the body
	HTMLBody string `json:"html_body,omitempty"`

	// EncryptionMode specifies how encryption should be handled
	// "none" - send in plaintext
	// "server" - server encrypts using NIP-46 bunker
	// "client" - client has pre-encrypted using NIP-07
	EncryptionMode EncryptionModeRequest `json:"encryption_mode"`

	// PreEncryptedBody is the ciphertext when EncryptionMode is "client"
	// This is the NIP-44 encrypted content from the client's browser extension
	PreEncryptedBody string `json:"pre_encrypted_body,omitempty"`

	// RecipientPubkeys maps email addresses to their Nostr pubkeys
	// Required when encryption is requested (either mode)
	// Client should discover these via NIP-05 before sending
	RecipientPubkeys map[string]string `json:"recipient_pubkeys,omitempty"`

	// InReplyTo is the Message-ID of the email being replied to (optional)
	InReplyTo string `json:"in_reply_to,omitempty"`

	// References is a list of Message-IDs for threading (optional)
	References []string `json:"references,omitempty"`

	// Attachments to offload to Blossom (optional). Content is base64-encoded.
	Attachments []AttachmentRequestV2 `json:"attachments,omitempty"`
}

// AttachmentRequestV2 is a single outgoing attachment in a v2 send request.
type AttachmentRequestV2 struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type,omitempty"`
	// DataBase64 is the standard-base64-encoded attachment bytes. For
	// client-side mode this should already be NIP-44 ciphertext.
	DataBase64 string `json:"data_base64"`
	// UploadAuth is, in client-side mode, a kind-24242 Blossom upload
	// authorization the sender signed with their own key for exactly these
	// bytes. The server stores the attachment only under the sender's own
	// authorization; it never signs for a client-side user.
	UploadAuth *nostr.Event `json:"upload_auth,omitempty"`
}

// AttachmentResponseV2 is a fetched attachment. For server-side/unencrypted
// attachments DataBase64 holds the decrypted bytes; for client-side mode
// RequiresClientDecryption is set and Ciphertext holds the NIP-44 payload.
// When returned as part of a GetEmail response (metadata-only), AttachmentID
// is set and DataBase64/Ciphertext are empty — the client fetches content via
// GET /email/{id}/attachments/{attachmentId}.
type AttachmentResponseV2 struct {
	AttachmentID             string `json:"attachment_id,omitempty"`
	Filename                 string `json:"filename"`
	ContentType              string `json:"content_type,omitempty"`
	DataBase64               string `json:"data_base64,omitempty"`
	Ciphertext               string `json:"ciphertext,omitempty"`
	RequiresClientDecryption bool   `json:"requires_client_decryption"`
	// Missing: the message had this file but its content was never saved.
	Missing bool `json:"missing,omitempty"`
}

// SendEmailResponseV2 is the response for the enhanced send email endpoint
type SendEmailResponseV2 struct {
	// Status indicates the overall result
	Status string `json:"status"`

	// MessageID is the assigned message ID
	MessageID string `json:"message_id,omitempty"`

	// EncryptionMode that was used
	EncryptionMode EncryptionModeRequest `json:"encryption_mode"`

	// RecipientResults shows per-recipient status
	RecipientResults []RecipientSendResult `json:"recipient_results,omitempty"`

	// FilesNotKept is how many attachments were sent but could not be saved
	// with the sender's copy in Sent.
	FilesNotKept int `json:"files_not_kept,omitempty"`

	// SentCopyMissing: the message was sent but could not be saved in Sent.
	SentCopyMissing bool `json:"sent_copy_missing,omitempty"`

	// Error message if status is "error"
	Error string `json:"error,omitempty"`
}

// RecipientSendResult contains the send status for a single recipient
type RecipientSendResult struct {
	// Email is the recipient's email address
	Email string `json:"email"`

	// Success indicates if delivery was accepted for this recipient
	Success bool `json:"success"`

	// Encrypted indicates if the message to this recipient was encrypted
	Encrypted bool `json:"encrypted"`

	// Unknown: the recipient's server had the message but never confirmed it. It
	// may have arrived, so it must not be sent again unasked.
	Unknown bool `json:"unknown,omitempty"`

	// Waiting: not delivered yet, and Mail keeps trying. The sender need not do
	// anything, and is told if it does not work.
	Waiting bool `json:"waiting,omitempty"`

	// Error message if this recipient failed
	Error string `json:"error,omitempty"`
}

// GetEmailResponseV2 is the enhanced response for retrieving an email
type GetEmailResponseV2 struct {
	ID      string   `json:"id"`
	From    string   `json:"from"`
	To      []string `json:"to"`
	CC      []string `json:"cc,omitempty"`
	Subject string   `json:"subject"`

	// Body contains plaintext if:
	// - Message was not encrypted
	// - Message was server-encrypted and user has NIP-46 signer
	// Empty if message requires client-side decryption
	Body string `json:"body,omitempty"`

	// HTMLBody contains HTML version if available
	HTMLBody string `json:"html_body,omitempty"`

	// EncryptedBody contains ciphertext when:
	// - Message was client-side encrypted (NIP-07)
	// - Message was server-encrypted but user can't decrypt (no NIP-46)
	// Client should decrypt this using NIP-07
	EncryptedBody string `json:"encrypted_body,omitempty"`

	// IsEncrypted indicates if the message is/was encrypted
	IsEncrypted bool `json:"is_encrypted"`

	// EncryptionMode indicates how the message was encrypted
	EncryptionMode encryption.EncryptionMode `json:"encryption_mode,omitempty"`

	// RequiresClientDecryption is true if the client needs to decrypt
	// using NIP-07. Body will be empty and EncryptedBody will contain ciphertext.
	RequiresClientDecryption bool `json:"requires_client_decryption"`

	// SenderPubkey for decryption (hex format)
	SenderPubkey string `json:"sender_pubkey,omitempty"`

	// Threading metadata (migration 012)
	MessageID  string `json:"message_id,omitempty"`
	InReplyTo  string `json:"in_reply_to,omitempty"`
	References string `json:"references,omitempty"` // space-separated; client splits on whitespace

	CreatedAt string   `json:"created_at"`
	ReadAt    string   `json:"read_at,omitempty"`
	Folder    string   `json:"folder"`
	Status    string   `json:"status,omitempty"`
	DeletedAt string   `json:"deleted_at,omitempty"`
	Labels    []string `json:"labels,omitempty"`

	// Attachment metadata list (content fetched separately per attachment)
	Attachments []AttachmentResponseV2 `json:"attachments,omitempty"`

	// Nostr signature verification (RFC-002)
	NostrVerified   bool   `json:"nostr_verified"`
	NostrVerifiedAt string `json:"nostr_verified_at,omitempty"`

	// Conversation (migration 015). ThreadID opens /email/thread/{id};
	// SenderCheck is nostr, domain, server, failed, none or own (Mail's own notices),
	// absent for older mail.
	ThreadID    string `json:"thread_id,omitempty"`
	SenderCheck string `json:"sender_check,omitempty"`
	// Direction is "sent" or "received"; OwnAddresses are the user's own. The
	// page needs both to work out who a reply goes to.
	Direction    string   `json:"direction,omitempty"`
	OwnAddresses []string `json:"own_addresses,omitempty"`

	NotDelivered []NotDeliveredV2 `json:"not_delivered,omitempty"`
}

// NotDeliveredV2 is a recipient who has not got a sent message: still being
// tried when TryingUntil is set, given up on when not.
type NotDeliveredV2 struct {
	Email       string `json:"email"`
	TryingUntil string `json:"trying_until,omitempty"`
	Unknown     bool   `json:"unknown,omitempty"` // it may have arrived
	Error       string `json:"error,omitempty"`
}

func notDeliveredList(of []transport.Waiting) []NotDeliveredV2 {
	var out []NotDeliveredV2
	for _, w := range of {
		n := NotDeliveredV2{Email: w.Address}
		if w.Failed != nil {
			n.Unknown, n.Error = w.Failed.Unknown, w.Failed.Why
		} else {
			n.TryingUntil = w.Until.UTC().Format("2006-01-02T15:04:05Z")
		}
		out = append(out, n)
	}
	return out
}

// EncryptionCapabilityResponse describes a user's encryption capabilities
type EncryptionCapabilityResponse struct {
	// Npub is the user's Nostr public key (hex)
	Npub string `json:"npub"`

	// PreferredMode is the recommended encryption mode for this user
	PreferredMode encryption.EncryptionMode `json:"preferred_mode"`
}

// DecryptRequestV2 is a request to decrypt an email body client-side
type DecryptRequestV2 struct {
	// EmailID is the email to get decryption info for
	EmailID string `json:"email_id"`
}

// DecryptResponseV2 provides data needed for client-side decryption
type DecryptResponseV2 struct {
	// Ciphertext to decrypt
	Ciphertext string `json:"ciphertext"`

	// SenderPubkey for NIP-44 decryption
	SenderPubkey string `json:"sender_pubkey"`

	// Algorithm identifier (e.g., "nip44-v2")
	Algorithm string `json:"algorithm"`
}

// RegisterAddressRequest is the request to register a unified address
type RegisterAddressRequest struct {
	// LocalPart is the desired username (e.g., "alice" for alice@cloistr.xyz)
	LocalPart string `json:"local_part"`

	// DisplayName is the user's display name
	DisplayName string `json:"display_name"`
}

// RegisterAddressResponse is the response after registering an address
type RegisterAddressResponse struct {
	// Email is the full email address (alice@cloistr.xyz)
	Email string `json:"email"`

	// LocalPart is the username portion
	LocalPart string `json:"local_part"`

	// Verified indicates if the address is verified
	Verified bool `json:"verified"`
}

// UnifiedAddressResponse describes a user's unified address
type UnifiedAddressResponse struct {
	// Npub is the user's Nostr public key (hex)
	Npub string `json:"npub"`

	// Email is their unified address (alice@cloistr.xyz)
	Email string `json:"email,omitempty"`

	// LocalPart is the username portion
	LocalPart string `json:"local_part,omitempty"`

	// DisplayName is the user's display name
	DisplayName string `json:"display_name,omitempty"`

	// HasAddress indicates if the user has registered an address
	HasAddress bool `json:"has_address"`

	// Verified indicates if the address is verified
	Verified bool `json:"verified"`
}

// ThreadSummaryResponse is one row in a group=thread list response.
type ThreadSummaryResponse struct {
	ThreadID       string   `json:"thread_id"`
	MessageCount   int      `json:"message_count"`
	UnreadCount    int      `json:"unread_count"`
	Participants   []string `json:"participants"`
	ID             string   `json:"id"`
	From           string   `json:"from"`
	To             string   `json:"to"`
	Subject        string   `json:"subject"`
	Folder         string   `json:"folder"`
	CreatedAt      string   `json:"created_at"`
	ReadAt         string   `json:"read_at,omitempty"`
	IsEncrypted    bool     `json:"is_encrypted"`
	SenderCheck    string   `json:"sender_check,omitempty"`
	Labels         []string `json:"labels,omitempty"`
	HasAttachments bool     `json:"has_attachments"`
	NostrVerified  bool     `json:"nostr_verified"`
}

// ListThreadsResponse is the response for GET /email?group=thread.
type ListThreadsResponse struct {
	Threads []ThreadSummaryResponse `json:"threads"`
	Total   int                     `json:"total"`
	Page    int                     `json:"page"`
	Limit   int                     `json:"limit"`
}

// ThreadMessageResponse is one message inside GET /email/thread/{id}.
// Same shape as GetEmailResponseV2 minus attachment content, plus new_participant.
type ThreadMessageResponse struct {
	ID                       string                 `json:"id"`
	From                     string                 `json:"from"`
	To                       []string               `json:"to"`
	CC                       []string               `json:"cc,omitempty"`
	Subject                  string                 `json:"subject"`
	Body                     string                 `json:"body,omitempty"`
	HTMLBody                 string                 `json:"html_body,omitempty"`
	EncryptedBody            string                 `json:"encrypted_body,omitempty"`
	IsEncrypted              bool                   `json:"is_encrypted"`
	EncryptionMode           string                 `json:"encryption_mode,omitempty"`
	RequiresClientDecryption bool                   `json:"requires_client_decryption"`
	SenderPubkey             string                 `json:"sender_pubkey,omitempty"`
	MessageID                string                 `json:"message_id,omitempty"`
	InReplyTo                string                 `json:"in_reply_to,omitempty"`
	References               string                 `json:"references,omitempty"`
	ThreadID                 string                 `json:"thread_id"`
	SenderCheck              string                 `json:"sender_check,omitempty"`
	NewParticipant           bool                   `json:"new_participant"`
	Folder                   string                 `json:"folder"`
	Labels                   []string               `json:"labels,omitempty"`
	Attachments              []AttachmentResponseV2 `json:"attachments,omitempty"`
	NostrVerified            bool                   `json:"nostr_verified"`
	NostrVerifiedAt          string                 `json:"nostr_verified_at,omitempty"`
	CreatedAt                string                 `json:"created_at"`
	ReadAt                   string                 `json:"read_at,omitempty"`
	Direction                string                 `json:"direction,omitempty"`
	NotDelivered             []NotDeliveredV2       `json:"not_delivered,omitempty"`
}

// GetThreadResponse is the response for GET /email/thread/{id}.
type GetThreadResponse struct {
	ThreadID string                  `json:"thread_id"`
	Messages []ThreadMessageResponse `json:"messages"`
	// OwnAddresses are the user's, so that a reply can leave them out.
	OwnAddresses []string `json:"own_addresses,omitempty"`
}
