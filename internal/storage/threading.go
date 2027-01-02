package storage

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/transport"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

// MaxMessageIDLen is RFC 5322's line limit. A longer id is no use as one, and
// indexing it would make Postgres refuse the message.
const MaxMessageIDLen = 998

// normMessageID normalises a single Message-ID value: trims whitespace and
// strips every leading '<' and every trailing '>' so that <<id@host>>,
// <id@host>, and id@host all produce the same string. An id over
// MaxMessageIDLen counts as none.
func normMessageID(id string) string {
	id = strings.TrimSpace(id)
	for strings.HasPrefix(id, "<") {
		id = id[1:]
	}
	for strings.HasSuffix(id, ">") {
		id = id[:len(id)-1]
	}
	id = strings.TrimSpace(id)
	if len(id) > MaxMessageIDLen {
		return ""
	}
	return id
}

// maxRefsPerEnd is how many ids of a References header are used from each end.
// All of them are looked up while the mailbox is locked, and a header can hold
// many thousands. The first names the conversation, the last the message answered.
const maxRefsPerEnd = 100

// collectRefIDsNorm merges the In-Reply-To and References fields of an email
// into a single deduplicated slice of normalised ids.
func collectRefIDsNorm(inReplyTo, references *string) []string {
	var raw []string
	if inReplyTo != nil && *inReplyTo != "" {
		raw = append(raw, *inReplyTo)
	}
	if references != nil && *references != "" {
		refs := strings.Fields(*references)
		if n := len(refs); n > 2*maxRefsPerEnd {
			refs = append(refs[:maxRefsPerEnd:maxRefsPerEnd], refs[n-maxRefsPerEnd:]...)
		}
		raw = append(raw, refs...)
	}
	seen := map[string]struct{}{}
	var out []string
	for _, part := range raw {
		n := normMessageID(part)
		if n == "" {
			continue
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ComputeSenderCheck is what a received message shows about its sender, for the
// address in From:
//   - "nostr": a Nostr signature for the address
//   - "domain": the address's own domain signed it (DKIM)
//   - "server": it came from a server of that domain (SPF), unsigned
//   - "failed": that domain signed another message, or says the server that
//     sent this one may not, and neither check passed
//   - "none": nobody knows. Also when another domain signed: everybody can.
func ComputeSenderCheck(nostrVerified bool, spf *transport.SPFCheckResult, dkim *transport.DKIMVerificationResult, from string) string {
	switch {
	case nostrVerified:
		return "nostr"
	case dkim.SignedFor(from):
		return "domain"
	case spf.Passed(from):
		return "server"
	case dkim.BrokenFor(from), spf.Failed(from):
		return "failed"
	}
	return "none"
}

// threadEmailTx assigns email.ThreadID inside the already-open transaction tx.
// The advisory lock on the mailbox must be held by the caller BEFORE this
// function is called.
//
// The message joins one conversation: the one of the newest message it answers,
// else the one of the oldest message that answers it (a reply can arrive before
// its parent), else a new one. It never moves other messages: anybody can put
// known ids in a header, so joining two existing conversations would let a
// stranger tie unrelated mail together, to be archived or deleted as one.
func threadEmailTx(ctx context.Context, tx *sql.Tx, email *Email) error {
	find := func(what, query string, arg interface{}) (string, error) {
		var tid string
		err := tx.QueryRowContext(ctx, query, email.MailboxPubkey, arg, email.ID).Scan(&tid)
		if err != nil && err != sql.ErrNoRows {
			return "", fmt.Errorf("threading %s lookup: %w", what, err)
		}
		return tid, nil
	}

	var threadID string
	var err error
	if len(email.RefIDsNorm) > 0 {
		if threadID, err = find("parent", `
			SELECT COALESCE(thread_id::text, id::text)
			FROM emails
			WHERE mailbox_pubkey = $1
			  AND message_id_norm = ANY($2)
			  AND id <> $3
			  AND deleted_at IS NULL
			ORDER BY created_at DESC
			LIMIT 1
		`, pq.Array(email.RefIDsNorm)); err != nil {
			return err
		}
	}
	if threadID == "" && email.MessageIDNorm != "" {
		if threadID, err = find("late-parent", `
			SELECT COALESCE(thread_id::text, id::text)
			FROM emails
			WHERE mailbox_pubkey = $1
			  AND ref_ids_norm @> ARRAY[$2]::text[]
			  AND id <> $3
			  AND deleted_at IS NULL
			ORDER BY created_at ASC
			LIMIT 1
		`, email.MessageIDNorm); err != nil {
			return err
		}
	}
	if threadID == "" {
		threadID = uuid.New().String()
	}
	email.ThreadID = &threadID
	return nil
}

// ThreadSummary holds the data for one row in a group=thread list response.
type ThreadSummary struct {
	ThreadID     string
	MessageCount int
	UnreadCount  int
	Participants []string // distinct from_address newest first, up to 3

	// Fields from the newest message in the thread (folder-scoped):
	ID             string
	FromAddress    string
	To             string // the shown message's To list
	Subject        string
	Folder         string
	CreatedAt      time.Time
	ReadAt         *time.Time
	IsEncrypted    bool
	SenderCheck    *string
	Labels         []string
	HasAttachments bool
	NostrVerified  bool
}
