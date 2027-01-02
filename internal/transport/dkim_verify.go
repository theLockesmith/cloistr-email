package transport

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/mail"
	"slices"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
	"go.uber.org/zap"
)

// maxSignatures is how many signatures of one message are checked: each costs a
// DNS lookup, and the sender decides how many there are.
const maxSignatures = 5

// DKIMVerificationResult is what the DKIM signatures of a received message say.
type DKIMVerificationResult struct {
	Signatures []DKIMSignatureResult

	// Ambiguous: a header line that is shown or decides how the text is read is
	// there twice. A signature covers only one of them, perhaps not the one shown.
	Ambiguous bool
}

// DKIMSignatureResult is one signature.
type DKIMSignatureResult struct {
	Domain string // who signed (d=)
	Valid  bool
	// Broken: the message is not the one that was signed. Not set when the key
	// could not be found or read.
	Broken bool
	// CoversSubject: the subject is part of what was signed.
	CoversSubject bool
}

// Valid reports whether anybody's signature is good. That alone says nothing
// about the sender: everybody can sign with a domain of their own.
func (r *DKIMVerificationResult) Valid() bool {
	return r != nil && slices.ContainsFunc(r.Signatures, func(s DKIMSignatureResult) bool { return s.Valid })
}

// SignedFor reports whether the domain of the From address signed the message
// as it is shown.
func (r *DKIMVerificationResult) SignedFor(from string) bool {
	return r != nil && !r.Ambiguous && slices.ContainsFunc(r.Signatures, func(s DKIMSignatureResult) bool {
		return s.Valid && s.CoversSubject && speaksFor(s.Domain, from)
	})
}

// BrokenFor reports whether the domain of the From address signed another
// message than this. Not so when somebody else's signature is good: mailing
// lists change a message and sign it again.
func (r *DKIMVerificationResult) BrokenFor(from string) bool {
	return r != nil && !r.Valid() && slices.ContainsFunc(r.Signatures, func(s DKIMSignatureResult) bool {
		return s.Broken && speaksFor(s.Domain, from)
	})
}

// speaksFor reports whether domain is the one of the address, or above it:
// example.org decides about mail.example.org, not the other way round.
func speaksFor(domain, address string) bool {
	at := strings.LastIndex(address, "@")
	if at < 0 {
		return false
	}
	of, domain := strings.ToLower(address[at+1:]), strings.ToLower(domain)
	return strings.Contains(domain, ".") && (of == domain || strings.HasSuffix(of, "."+domain))
}

// DKIMVerifier checks DKIM signatures of received mail. It only reports: a
// message is never refused for them.
type DKIMVerifier struct {
	logger    *zap.Logger
	lookupTXT func(ctx context.Context, name string) ([]string, error) // replaced in tests
}

// NewDKIMVerifier creates a DKIM verifier.
func NewDKIMVerifier(logger *zap.Logger) *DKIMVerifier {
	return &DKIMVerifier{logger: logger, lookupTXT: net.DefaultResolver.LookupTXT}
}

// shownOnce are the header lines of which one message may have only one.
var shownOnce = []string{"From", "Sender", "Reply-To", "To", "Cc", "Date", "Subject", "Mime-Version", "Content-Type", "Content-Transfer-Encoding"}

// Verify checks the signatures of a message.
func (v *DKIMVerifier) Verify(ctx context.Context, message []byte) *DKIMVerificationResult {
	result := &DKIMVerificationResult{Ambiguous: true}
	if m, err := mail.ReadMessage(bytes.NewReader(message)); err == nil {
		result.Ambiguous = slices.ContainsFunc(shownOnce, func(name string) bool { return len(m.Header[name]) > 1 })
	}

	checked, err := dkim.VerifyWithOptions(bytes.NewReader(message), &dkim.VerifyOptions{
		LookupTXT:        func(name string) ([]string, error) { return v.lookupTXT(ctx, name) },
		MaxVerifications: maxSignatures,
	})
	if err != nil && !errors.Is(err, dkim.ErrTooManySignatures) {
		v.logger.Debug("DKIM signatures could not be checked", zap.Error(err))
		return result
	}
	for _, c := range checked {
		result.Signatures = append(result.Signatures, DKIMSignatureResult{
			Domain:        c.Domain,
			Valid:         c.Err == nil,
			Broken:        c.Err != nil && !dkim.IsTempFail(c.Err) && !dkim.IsPermFail(c.Err),
			CoversSubject: slices.ContainsFunc(c.HeaderKeys, func(k string) bool { return strings.EqualFold(k, "Subject") }),
		})
	}
	return result
}

// Context key for DKIM verification result
type dkimResultKeyType string

const dkimResultKey dkimResultKeyType = "dkim_result"

// GetDKIMResult retrieves the DKIM verification result from context
func GetDKIMResult(ctx context.Context) *DKIMVerificationResult {
	if result, ok := ctx.Value(dkimResultKey).(*DKIMVerificationResult); ok {
		return result
	}
	return nil
}
