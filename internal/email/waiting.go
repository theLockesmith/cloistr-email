package email

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.uber.org/zap"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/storage"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/transport"
)

// keepForLater queues the message for the recipients who may still get it, and
// returns them. Nil when there are none, or the queue cannot be used: then the
// sender is told to try again, as before there was one.
func (s *Service) keepForLater(ctx context.Context, sender string, msg *transport.Message, sent *transport.DeliveryResult) map[string]bool {
	if s.queue == nil || sent == nil || len(sent.Raw) == 0 {
		return nil
	}
	waiting := map[string]bool{}
	var to []string
	for _, r := range sent.Recipients {
		if transport.CanWait(r.Error) && !waiting[r.Address] {
			waiting[r.Address] = true
			to = append(to, r.Address)
		}
	}
	if len(to) == 0 {
		return nil
	}
	// The queue sends nothing for a mailbox that is not there.
	mailbox, err := s.db.EnsureMailbox(ctx, sender)
	if err == nil && mailbox.DeletedAt != nil {
		err = errors.New("the mailbox is deleted")
	}
	if err == nil {
		err = s.queue.Enqueue(ctx, &transport.QueuedMessage{
			MessageID: msg.MessageID,
			From:      msg.FromAddress,
			To:        to,
			Raw:       sent.Raw,
			QueueMetadata: transport.QueueMetadata{
				SenderPubkey: sender,
				Encrypted:    msg.IsPreEncrypted,
			},
		})
	}
	if err != nil {
		s.logger.Error("Cannot keep a message for trying again later", zap.Error(err))
		return nil
	}
	return waiting
}

// SendWaiting is send for accounts that may still send when a waiting message is
// tried again. A suspended sender's message is given up on, and the sender told.
func (s *Service) SendWaiting(send transport.DeliverFunc) transport.DeliverFunc {
	return func(ctx context.Context, m *transport.QueuedMessage) []transport.NotDelivered {
		suspended, err := s.identitySvc.Suspended(ctx, m.SenderPubkey)
		if err != nil {
			s.logger.Error("Not trying a waiting message: cannot tell whether its sender may send", zap.Error(err))
			return transport.NotSent(m.To, transport.ErrNotTried)
		}
		if suspended {
			return transport.NotSent(m.To, transport.ErrSenderSuspended)
		}
		return send(ctx, m)
	}
}

// waitingFor adds to sent messages who has not got them yet, or at all.
func (s *Service) waitingFor(ctx context.Context, sender string, messages ...*GetEmailResult) {
	if s.queue == nil {
		return
	}
	var ids []string
	for _, m := range messages {
		if m.Direction == "sent" && m.MessageID != "" {
			ids = append(ids, m.MessageID)
		}
	}
	state, err := s.queue.StateOf(ctx, sender, ids)
	if err != nil {
		s.logger.Warn("Cannot say who has not got a message", zap.Error(err))
		return
	}
	for _, m := range messages {
		if m.Direction == "sent" {
			m.Waiting = state[m.MessageID]
		}
	}
}

// TellGivenUp puts one notice in the sender's own inbox about everybody a
// message did not reach. It is not mail: nothing is sent. Repeating it for the
// same message changes nothing.
func (s *Service) TellGivenUp(ctx context.Context, m *transport.QueuedMessage) error {
	_, domain, _ := strings.Cut(m.From, "@")
	subject, err := s.db.SentSubject(ctx, m.SenderPubkey, m.MessageID)
	if err != nil {
		return err
	}
	title, about := "Your message was not delivered", "Your message"
	if subject != "" {
		title, about = "Not delivered: "+subject, "Your message “"+subject+"”"
	}
	err = s.db.CreateEmail(ctx, &storage.Email{
		MailboxPubkey: m.SenderPubkey,
		MessageID:     nonEmptyPtr("not-delivered." + m.ID + "@" + domain),
		FromAddress:   "mailer-daemon@" + domain,
		ToAddress:     m.From,
		Subject:       title,
		Body:          givenUpText(about+" of "+m.CreatedAt.UTC().Format("2 January 2006"), m.Failed),
		SenderCheck: stringPtr("own"), // written here, signed by nobody
		Direction:   "received",
		Folder:      "INBOX",
		Status:      "active",
	})
	if errors.Is(err, storage.ErrDuplicateMessage) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("store the notice: %w", err)
	}
	return nil
}

func givenUpText(message string, failed []transport.Undelivered) string {
	var no, perhaps strings.Builder
	for _, f := range failed {
		list := &no
		if f.Unknown {
			list = &perhaps
		}
		fmt.Fprintf(list, "  %s: %s.\n", f.Address, strings.TrimRight(f.Why, "."))
	}
	var b strings.Builder
	if no.Len() > 0 {
		fmt.Fprintf(&b, "%s was not delivered to:\n\n%s\nWe have stopped trying. The message is in Sent. To try them again, open it there and forward it to them only.\n", message, no.String())
	}
	if perhaps.Len() > 0 {
		if no.Len() > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "%s may have arrived, but we could not confirm it:\n\n%s", message, perhaps.String())
	}
	b.WriteString("\nThis notice was written by Cloistr Mail. Nobody reads replies to it.\n")
	return b.String()
}
