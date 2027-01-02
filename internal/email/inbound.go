// Package email provides email processing functionality.
package email

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/encryption"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/storage"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/transport"
	"go.uber.org/zap"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
)

// InboundProcessor handles incoming email messages
type InboundProcessor struct {
	db       *storage.PostgreSQL
	verifier *EmailVerifier
	logger   *zap.Logger
	uploader AttachmentUploader
}

// AttachmentUploader offloads inbound attachment bytes to blob storage.
//
// Injected rather than constructed here so the processor never holds the
// signing key or the attachment KEK itself. Optional: a nil uploader means the
// bytes cannot be stored, which is handled explicitly rather than by panicking.
type AttachmentUploader interface {
	// UploadFor seals data for the attachment row attachmentID and stores it,
	// returning where it went and the wrapped key (bound to that row).
	UploadFor(ctx context.Context, attachmentID string, data []byte) (StoredBlob, error)
}

// StoredBlob is a sealed blob on Blossom: its hash, a retrieval URL, and its
// key wrapped under the attachment KEK.
type StoredBlob struct {
	SHA256 string
	URL    string
	Key    string
}

// SetAttachmentUploader enables inbound attachment storage.
//
// A setter rather than a constructor parameter so existing callers and tests
// keep working, and so a deployment without Blossom configured simply stores
// attachment METADATA (see storeAttachments) instead of failing to build.
func (p *InboundProcessor) SetAttachmentUploader(u AttachmentUploader) { p.uploader = u }

// NewInboundProcessor creates a new inbound processor
func NewInboundProcessor(db *storage.PostgreSQL, nip05Resolver *encryption.NIP05Resolver, logger *zap.Logger) *InboundProcessor {
	var verifier *EmailVerifier
	if nip05Resolver != nil {
		verifier = NewEmailVerifier(nip05Resolver, logger)
	}

	return &InboundProcessor{
		db:       db,
		verifier: verifier,
		logger:   logger,
	}
}

// HandleMessage implements transport.MessageHandler
func (p *InboundProcessor) HandleMessage(ctx context.Context, from string, to []string, data []byte) error {
	p.logger.Debug("Processing inbound message",
		zap.Int("recipient_count", len(to)),
		zap.Int("size", len(data)))

	// Parse the message
	parsed, err := p.parseMessage(data)
	if err != nil {
		p.logger.Error("Failed to parse message", zap.Error(err))
		return transport.NewPermanentError(fmt.Errorf("invalid message format: %w", err))
	}

	// Use envelope from if header From is missing
	if parsed.From == "" {
		parsed.From = from
	}

	// Verify Nostr signature if present
	var verifyResult *VerificationResult
	if p.verifier != nil && parsed.NostrPubkey != "" {
		verifiable := &VerifiableEmail{
			Headers:            parsed.Headers,
			Body:               parsed.Body,
			NostrPubkey:        parsed.NostrPubkey,
			NostrSig:           parsed.NostrSig,
			NostrSignedHeaders: strings.Join(parsed.NostrHeaders, ";"),
			FromAddress:        parsed.From,
		}
		verifyResult = p.verifier.Verify(ctx, verifiable)
		p.logger.Debug("Nostr signature verification",
			zap.Bool("valid", verifyResult.Valid),
			zap.Bool("nip05_verified", verifyResult.NIP05Verified))
	}

	return p.deliver(ctx, parsed, to, verifyResult)
}

// ValidateRecipient implements transport.RecipientValidator.
//
// Authority for "is this a deliverable address" is the shared addresses table
// (owned by cloistr-me), NOT any local record: a user who has picked a handle
// must be able to receive mail before they have ever logged in here. Any
// active alias resolves to its owner's single mailbox.
func (p *InboundProcessor) ValidateRecipient(ctx context.Context, address string) error {
	pubkey, err := p.resolveRecipientPubkey(ctx, address)
	if err != nil {
		return fmt.Errorf("%w: %w", transport.ErrRecipientLookup, err)
	}
	if pubkey == "" {
		return fmt.Errorf("no such recipient: %s", address)
	}
	return nil
}

// StripPlusTag removes a `+tag` suffix from the LOCAL part of an address.
//
//	alice+newsletter@cloistr.xyz -> alice@cloistr.xyz
//
// Plus addressing (RFC 5233 sub-addressing) is something users expect to just
// work — it is how people filter signups without handing out their real
// address. Without it every tagged address bounced as "no such recipient",
// which is worse than not offering the feature: the address looks accepted
// until mail to it silently fails.
//
// Two deliberate edge cases:
//
//   - The `+` must be in the local part, never the domain. `a@b+c.com` is a
//     (strange) domain, not a tag, so only the text before the LAST `@` is
//     considered.
//   - A local part that STARTS with `+` is not stripped. `+tag@domain` would
//     otherwise reduce to `@domain` — an empty mailbox name that must not be
//     allowed to match anything.
func StripPlusTag(address string) string {
	at := strings.LastIndex(address, "@")
	if at <= 0 {
		return address // no local part, or no @ at all — nothing to strip
	}
	local, domain := address[:at], address[at+1:]

	// A QUOTED local part means the `+` is literal, not a tag: `"a+b"@x` is a
	// mailbox actually named `a+b` (RFC 5322 quoted-string). Stripping there
	// would redirect mail to a different mailbox entirely.
	//
	// An unquoted `@` in the local part means the address is malformed. Leave it
	// untouched rather than rewriting it into a DIFFERENT malformed address —
	// it will not match a real account either way, and quietly reshaping a bad
	// input is how a lookup ends up hitting the wrong row.
	if strings.HasPrefix(local, `"`) || strings.Contains(local, "@") {
		return address
	}

	if plus := strings.Index(local, "+"); plus > 0 {
		local = local[:plus]
	}
	return local + "@" + domain
}

// resolveRecipientPubkey maps an inbound recipient address to the owning
// pubkey via the shared addresses table. Returns ("", nil) when the address
// is unknown or inactive.
//
// The EXACT address is tried first, then the plus-tag-stripped form. Order
// matters: someone who has literally registered `alice+work@cloistr.xyz` as a
// distinct address must keep receiving mail at it, rather than having it
// silently redirected to `alice@`.
func (p *InboundProcessor) resolveRecipientPubkey(ctx context.Context, address string) (string, error) {
	addr, err := p.db.GetAddressByEmail(ctx, address)
	if err != nil {
		return "", fmt.Errorf("recipient lookup failed: %w", err)
	}
	if addr != nil && addr.Active {
		return addr.Pubkey, nil
	}

	base := StripPlusTag(address)
	if base == address {
		return "", nil // no tag to fall back on
	}

	addr, err = p.db.GetAddressByEmail(ctx, base)
	if err != nil {
		return "", fmt.Errorf("recipient lookup failed: %w", err)
	}
	if addr == nil || !addr.Active {
		return "", nil
	}
	return addr.Pubkey, nil
}

// ParsedMessage represents a parsed email message
type ParsedMessage struct {
	RawMessage []byte
	MessageID  string
	From       string
	To         []string
	CC         []string
	Subject    string
	Date       time.Time
	Body       string
	HTMLBody   string
	Headers    map[string]string

	// Nostr headers
	NostrPubkey  string
	NostrSig     string
	NostrHeaders []string
	IsEncrypted  bool   // the text is ciphertext for the reader's key
	EncryptedBy  string // key that encrypted it

	// References for threading
	InReplyTo  string
	References []string

	// Attachments extracted from the MIME tree, in the order encountered.
	Attachments []ParsedAttachment
}

// ParsedAttachment is one decoded non-body MIME part.
//
// Data is the DECODED bytes. Inbound attachments are almost always
// base64-encoded, so the raw part bytes are useless — storing them without
// decoding produces a file that is corrupt on download.
type ParsedAttachment struct {
	Filename    string
	ContentType string
	// ContentID backs `cid:` references in HTML bodies (inline images).
	ContentID string
	// Inline marks `Content-Disposition: inline` parts — real attachments to
	// store, but ones a client should render in place rather than list.
	Inline bool
	Data   []byte
}

// parseMessage parses a raw email message
func (p *InboundProcessor) parseMessage(data []byte) (*ParsedMessage, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("failed to parse message: %w", err)
	}

	// Convert headers to map
	headers := make(map[string]string)
	for key := range msg.Header {
		headers[strings.ToLower(key)] = msg.Header.Get(key)
	}

	parsed := &ParsedMessage{
		RawMessage: data,
		MessageID:  msg.Header.Get("Message-ID"),
		Subject:    decodeHeader(msg.Header.Get("Subject")),
		InReplyTo:  msg.Header.Get("In-Reply-To"),
		Headers:    headers,
	}

	// Parse From
	if fromHeader := msg.Header.Get("From"); fromHeader != "" {
		if addr, err := mail.ParseAddress(fromHeader); err == nil {
			parsed.From = addr.Address
			if needsQuotes(addr.Address) {
				parsed.From = strings.Trim((&mail.Address{Address: addr.Address}).String(), "<>")
			}
		} else {
			parsed.From = fromHeader
		}
	}

	// Parse To
	if toHeader := msg.Header.Get("To"); toHeader != "" {
		parsed.To = parseAddressList(toHeader)
	}

	// Parse CC
	if ccHeader := msg.Header.Get("Cc"); ccHeader != "" {
		parsed.CC = parseAddressList(ccHeader)
	}

	// Parse Date
	if dateHeader := msg.Header.Get("Date"); dateHeader != "" {
		if t, err := mail.ParseDate(dateHeader); err == nil {
			parsed.Date = t
		}
	}
	if parsed.Date.IsZero() {
		parsed.Date = time.Now()
	}

	// Parse References
	if refHeader := msg.Header.Get("References"); refHeader != "" {
		parsed.References = strings.Fields(refHeader)
	}

	// Parse Nostr headers
	parsed.NostrPubkey = msg.Header.Get("X-Nostr-Pubkey")
	parsed.NostrSig = msg.Header.Get("X-Nostr-Sig")
	if signedHeaders := msg.Header.Get("X-Nostr-Signed-Headers"); signedHeaders != "" {
		parsed.NostrHeaders = strings.Split(signedHeaders, ":")
	}

	// Check for encryption
	parsed.IsEncrypted = strings.TrimSpace(msg.Header.Get(encryption.HeaderNostrEncrypted)) == "true"
	parsed.EncryptedBy = strings.TrimSpace(msg.Header.Get(encryption.HeaderNostrSender))

	// Parse body
	if err := p.parseBody(msg, parsed); err != nil {
		p.logger.Warn("Failed to parse message body", zap.Error(err))
		// A damaged message (cut off, or without its closing boundary) keeps the
		// parts read so far. With nothing readable, show the raw body.
		if parsed.Body == "" && parsed.HTMLBody == "" && len(parsed.Attachments) == 0 {
			if again, err := mail.ReadMessage(bytes.NewReader(data)); err == nil {
				body, _ := io.ReadAll(again.Body)
				parsed.Body = string(body)
			}
		}
	}

	parsed.markClientEncrypted()
	return parsed, nil
}

// parseBody extracts plain text and HTML bodies from the message
func (p *InboundProcessor) parseBody(msg *mail.Message, parsed *ParsedMessage) error {
	contentType := msg.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "text/plain"
	}

	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		// Assume plain text if content type is invalid
		body, _ := io.ReadAll(msg.Body)
		parsed.Body = string(body)
		return nil
	}

	if strings.HasPrefix(mediaType, "multipart/") {
		return p.parseMultipart(msg.Body, mediaType, params["boundary"], parsed)
	}

	// Simple message. Decoded like a multipart part: a single-part body is
	// just as likely to be base64 or quoted-printable (Cloistr's own
	// plaintext sends are base64), and storing it undecoded showed the
	// recipient the encoded text.
	raw, err := io.ReadAll(msg.Body)
	if err != nil {
		return err
	}
	decoded := decodeTransferEncoding(raw, msg.Header.Get("Content-Transfer-Encoding"))
	if !strings.HasPrefix(mediaType, "text/") && !parsed.IsEncrypted {
		// The whole message is one file, as scanners and fax gateways send.
		_, dispParams, _ := mime.ParseMediaType(msg.Header.Get("Content-Disposition"))
		name := dispParams["filename"]
		if name == "" {
			name = params["name"]
		}
		if name == "" {
			name = defaultAttachmentName(mediaType, 1)
		}
		parsed.Attachments = append(parsed.Attachments, ParsedAttachment{Filename: name, ContentType: mediaType, Data: decoded})
		return nil
	}
	body := decodeCharset(decoded, params["charset"])

	if strings.HasPrefix(mediaType, "text/html") {
		parsed.HTMLBody = string(body)
	} else {
		parsed.Body = string(body)
	}

	return nil
}

// parseMultipart parses a multipart message
func (p *InboundProcessor) parseMultipart(body io.Reader, multipartType, boundary string, parsed *ParsedMessage) error {
	mr := multipart.NewReader(body, boundary)

	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		contentType := part.Header.Get("Content-Type")
		if contentType == "" {
			contentType = "text/plain" // RFC 2046 5.1
		}
		mediaType, params, _ := mime.ParseMediaType(contentType)

		if strings.HasPrefix(mediaType, "multipart/") {
			// Nested multipart
			if err := p.parseMultipart(part, mediaType, params["boundary"], parsed); err != nil {
				p.logger.Warn("Failed to parse nested multipart", zap.Error(err))
			}
			continue
		}

		raw, err := io.ReadAll(part)
		if err != nil {
			// The message was cut off inside this part: keep what arrived.
			p.logger.Warn("Message part is incomplete", zap.Int("bytes", len(raw)), zap.Error(err))
			if len(raw) == 0 {
				continue
			}
		}

		// Decode Content-Transfer-Encoding. This was previously skipped, so
		// every quoted-printable body was stored with literal `=20`/`=3D`
		// sequences in it and every base64 part was stored as base64 text.
		data := decodeTransferEncoding(raw, part.Header.Get("Content-Transfer-Encoding"))

		disposition, dispParams, _ := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		filename := dispParams["filename"]
		if filename == "" {
			// Some senders omit the disposition filename and only set
			// Content-Type: application/pdf; name="x.pdf".
			filename = params["name"]
		}

		// A part is an attachment when it SAYS so, or when it is named, or when
		// it is not a body media type. Testing the media type alone is what made
		// an attached .txt file silently overwrite the message body.
		isAttachment := disposition == "attachment" || filename != "" ||
			(!strings.HasPrefix(mediaType, "text/plain") && !strings.HasPrefix(mediaType, "text/html"))

		if !isAttachment {
			text := string(decodeCharset(data, params["charset"]))
			if parsed.addText(mediaType, multipartType, text) {
				continue
			}
		}

		if filename == "" {
			// Unnamed attachments are legal (inline images usually are). Give it
			// a stable name so it is downloadable rather than discarded.
			filename = defaultAttachmentName(mediaType, len(parsed.Attachments)+1)
		}

		parsed.Attachments = append(parsed.Attachments, ParsedAttachment{
			Filename:    filename,
			ContentType: mediaType,
			ContentID:   strings.Trim(part.Header.Get("Content-ID"), "<>"),
			Inline:      disposition == "inline",
			Data:        data,
		})
	}

	return nil
}

// addText adds an inline text part to the message, and reports whether it did.
//
// In multipart/alternative the parts are versions of one text, so one of each
// kind is enough. Anywhere else each part is text of its own (a mailing list's
// footer, writing after an attachment) and is added to what came before.
// Encrypted text cannot be added to without breaking it: a further part is left
// for the caller to keep as an attachment.
func (m *ParsedMessage) addText(mediaType, multipartType, text string) bool {
	isHTML := strings.HasPrefix(mediaType, "text/html")
	have := &m.Body
	if isHTML {
		have = &m.HTMLBody
	}
	switch {
	case *have == "":
		*have = text
	case multipartType == "multipart/alternative" || strings.TrimSpace(text) == "":
	case m.IsEncrypted:
		return false
	case isHTML:
		m.HTMLBody += "<hr>" + text
	default:
		m.Body += "\n\n" + text
		if m.HTMLBody != "" {
			// The formatted view must not hide it.
			m.HTMLBody += `<hr><div style="white-space:pre-wrap">` + html.EscapeString(text) + "</div>"
		}
	}
	return true
}

// decodeCharset converts a decoded text body to UTF-8 from the charset the
// sender declared. An unknown or missing charset is left alone; storableText
// deals with whatever is still not UTF-8.
func decodeCharset(b []byte, charset string) []byte {
	// ASCII is UTF-8 already, and senders label real UTF-8 as ASCII too.
	if l := strings.ToLower(strings.TrimSpace(charset)); (l == "us-ascii" || l == "ascii") && utf8.Valid(b) {
		return b
	}
	r, err := charsetReader(charset, bytes.NewReader(b))
	if err != nil {
		return b
	}
	out, err := io.ReadAll(r)
	if err != nil {
		return b
	}
	return out
}

// charsetReader decodes any charset mail or the web uses to UTF-8. Following
// the web's rule, "iso-8859-1" is read as windows-1252, its superset, which is
// what senders who declare it almost always mean.
func charsetReader(charset string, r io.Reader) (io.Reader, error) {
	enc, err := htmlindex.Get(charset)
	if err != nil {
		return nil, fmt.Errorf("unknown charset %q: %w", charset, err)
	}
	if enc == encoding.Replacement {
		// Charsets the web refuses to decode: everything becomes one U+FFFD.
		return nil, fmt.Errorf("unsupported charset %q", charset)
	}
	return enc.NewDecoder().Reader(r), nil
}

// maxSenderKeyLen is the width of emails.sender_npub.
const maxSenderKeyLen = 128

// storableText makes any received text acceptable to PostgreSQL, which refuses
// NUL and invalid UTF-8, and would refuse the whole message with it.
func storableText(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD")
}

// decodeTransferEncoding decodes a MIME part body per its
// Content-Transfer-Encoding header.
//
// Unknown or absent encodings (7bit, 8bit, binary) are returned untouched, and
// a DECODE FAILURE returns the raw bytes rather than an error: a body that is
// slightly wrong is better than a message that fails to deliver, and inbound
// mail from the open internet is routinely malformed.
func decodeTransferEncoding(raw []byte, encoding string) []byte {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		// Mail base64 is line-wrapped, and some senders pad incorrectly.
		// Stripping whitespace first makes the common cases decode.
		clean := strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, string(raw))
		decoded, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			// Try the lenient raw-encoding variant before giving up.
			if d2, err2 := base64.RawStdEncoding.DecodeString(strings.TrimRight(clean, "=")); err2 == nil {
				return d2
			}
			return raw
		}
		return decoded
	case "quoted-printable":
		decoded, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(raw)))
		if err != nil {
			return raw
		}
		return decoded
	default:
		return raw
	}
}

// defaultAttachmentName names a part that arrived without a filename.
func defaultAttachmentName(mediaType string, n int) string {
	ext := ""
	if exts, err := mime.ExtensionsByType(mediaType); err == nil && len(exts) > 0 {
		ext = exts[0]
	}
	return fmt.Sprintf("attachment-%d%s", n, ext)
}

// receivedRecord builds the stored row for an inbound message delivered to
// recipient's mailbox (pubkey). Split out of storeForRecipient so what is kept
// from a parsed message can be tested without a database.
//
// spfResult and dkimResult are the receipt-time verification outcomes; either
// may be nil when that check was not configured. sender_check is derived from
// them (and from verifyResult.Valid) using storage.ComputeSenderCheck.
func receivedRecord(
	parsed *ParsedMessage,
	recipient, pubkey string,
	verifyResult *VerificationResult,
	spfResult *transport.SPFCheckResult,
	dkimResult *transport.DKIMVerificationResult,
) *storage.Email {
	email := &storage.Email{
		MailboxPubkey: pubkey,
		FromAddress:   storableText(parsed.From),
		ToAddress:     recipient,
		Subject:       storableText(parsed.Subject),
		Body:          storableText(parsed.Body),
		Direction:     "received",
		Status:        "active",
		Folder:        "INBOX",
	}

	if parsed.MessageID != "" {
		id := storableText(parsed.MessageID)
		email.MessageID = &id
	}
	if parsed.InReplyTo != "" && len(parsed.InReplyTo) <= maxMessageIDLen { // the column is indexed
		id := storableText(parsed.InReplyTo)
		email.InReplyTo = &id
	}
	if len(parsed.References) > 0 {
		refs := storableText(strings.Join(parsed.References, " "))
		email.References = &refs
	}

	if parsed.HTMLBody != "" {
		htmlBody := storableText(parsed.HTMLBody)
		email.HTMLBody = &htmlBody
	}

	// ToAddress is the address this copy was delivered to; ToList is everyone
	// the sender addressed, which reply-all needs.
	if len(parsed.To) > 0 {
		toList := storableText(strings.Join(parsed.To, ", "))
		email.ToList = &toList
	}

	if len(parsed.CC) > 0 {
		cc := storableText(strings.Join(parsed.CC, ", "))
		email.CC = &cc
	}

	// sender_npub is a key; a header that cannot be one is not kept (the
	// column would refuse it and the message with it).
	if parsed.NostrPubkey != "" && len(parsed.NostrPubkey) <= maxSenderKeyLen {
		key := storableText(parsed.NostrPubkey)
		email.SenderNpub = &key
	}

	if parsed.IsEncrypted {
		mode := string(encryption.ModeClientSide)
		email.IsEncrypted = true
		email.EncryptionMode = &mode
		email.SenderNpub = &parsed.EncryptedBy // needed to open it
	}

	// Set verification status
	nostrVerified := false
	if verifyResult != nil {
		email.NostrVerified = verifyResult.Valid
		nostrVerified = verifyResult.Valid
		if verifyResult.Reason != "" {
			reason := storableText(verifyResult.Reason)
			email.NostrVerificationError = &reason
		}
		if verifyResult.Valid {
			now := time.Now()
			email.NostrVerifiedAt = &now
		}
	}

	// sender_check: derive from Nostr, SPF and DKIM results.
	sc := storage.ComputeSenderCheck(nostrVerified, spfResult, dkimResult, parsed.From)
	email.SenderCheck = &sc

	return email
}

// storeForRecipient stores the message for a specific recipient
func (p *InboundProcessor) storeForRecipient(ctx context.Context, parsed *ParsedMessage, recipient string, verifyResult *VerificationResult) error {
	// Resolve the recipient address to its owning pubkey, then land the message
	// in that pubkey's single mailbox. Aliases converge here: every active
	// address for a pubkey delivers to the same mailbox.
	pubkey, err := p.resolveRecipientPubkey(ctx, recipient)
	if err != nil {
		return err
	}
	if pubkey == "" {
		return fmt.Errorf("%w: %s", errNoSuchRecipient, recipient)
	}

	// The mailbox is created on first delivery — the addresses table already
	// authorized this recipient, so no prior login is required.
	if _, err := p.db.EnsureMailbox(ctx, pubkey); err != nil {
		return fmt.Errorf("failed to ensure mailbox: %w", err)
	}

	// Extract SPF/DKIM results from context (set by transport/inbound.go before
	// calling HandleMessage).
	spfResult := transport.GetSPFResult(ctx)
	dkimResult := transport.GetDKIMResult(ctx)

	email := receivedRecord(parsed, recipient, pubkey, verifyResult, spfResult, dkimResult)

	id, delivered, err := p.chooseMessageID(ctx, email, parsed)
	if err != nil {
		return fmt.Errorf("check for an earlier copy: %w", err)
	}
	if delivered {
		// A sender's retry, or two aliases of one mailbox.
		p.logger.Info("Message already in this mailbox")
		return nil
	}
	email.MessageID = &id

	atts, err := p.uploadAttachments(ctx, parsed.Attachments)
	if err != nil {
		return err
	}
	if err := p.storeWithAttachments(ctx, email, atts); err != nil {
		return err
	}

	p.logger.Info("Stored inbound email",
		zap.String("id", email.ID),
		zap.Bool("encrypted", parsed.IsEncrypted),
		zap.Int("attachments", len(parsed.Attachments)),
		zap.Bool("nostr_verified", email.NostrVerified))

	return nil
}

// parseAddressList returns the addresses in a To or Cc line. What is none is left
// out: the line may be anybody's words, and the page shows these as addresses.
func parseAddressList(header string) []string {
	var found []string
	if addrs, err := mail.ParseAddressList(header); err == nil {
		for _, a := range addrs {
			if !needsQuotes(a.Address) {
				found = append(found, a.Address)
			}
		}
		return found
	}
	// One bad entry must not cost the others.
	for _, part := range strings.FieldsFunc(header, func(r rune) bool { return r == ',' || r == ';' }) {
		if a, err := mail.ParseAddress(strings.TrimSpace(part)); err == nil && !needsQuotes(a.Address) {
			found = append(found, a.Address)
		}
	}
	return found
}

// needsQuotes reports an address such as "call 555 0100"@x.example, whose name
// part may be any words. The parser takes the quotes off.
func needsQuotes(address string) bool {
	a, err := mail.ParseAddress(address)
	return err != nil || a.Address != address
}

// decodeHeader decodes RFC 2047 encoded headers
func decodeHeader(header string) string {
	dec := &mime.WordDecoder{CharsetReader: charsetReader}
	decoded, err := dec.DecodeHeader(header)
	if err != nil {
		return header
	}
	return decoded
}
