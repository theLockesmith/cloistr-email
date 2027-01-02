package transport

import (
	"bytes"
	"context"
	"errors"
	"mime"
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
	// Broken: the message is not the one that was signed. Not set when that could
	// not be found out.
	Broken bool
	// CoversShown: nobody else can have added words to what is shown; see
	// mustBeSigned.
	CoversShown bool
	// CoversType: the content type was signed. Without it somebody can still hide
	// or garble signed text, with another boundary or character set. Kept in case
	// that is to matter one day.
	CoversType bool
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
		return s.Valid && s.CoversShown && speaksFor(s.Domain, from)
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
var shownOnce = []string{"From", "Sender", "Reply-To", "To", "Cc", "Date", "Subject", "Mime-Version", "Content-Type", "Content-Transfer-Encoding", "Content-Disposition"}

// mustBeSigned names the header lines that put words on the page. The text
// itself always is signed, From too: the library sees to both. Who resends a
// signed letter can add or change every other line.
func mustBeSigned(h mail.Header) []string {
	names := []string{"Subject"}
	need := func(name string) {
		if h[name] != nil {
			names = append(names, name)
		}
	}
	// What is no address in them is shown as it is.
	need("To")
	need("Cc")
	kind, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err == nil && !strings.HasPrefix(kind, "text/") && !strings.HasPrefix(kind, "multipart/") {
		// The whole letter is shown as one file, under the name given here.
		need("Content-Type")
		need("Content-Disposition")
	}
	return names
}

// Verify checks the signatures of a message.
func (v *DKIMVerifier) Verify(ctx context.Context, message []byte) *DKIMVerificationResult {
	result := &DKIMVerificationResult{Ambiguous: true}
	var needed []string
	if m, err := mail.ReadMessage(bytes.NewReader(message)); err == nil {
		needed = mustBeSigned(m.Header)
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
		covered := func(name string) bool {
			return slices.ContainsFunc(c.HeaderKeys, func(k string) bool { return strings.EqualFold(k, name) })
		}
		result.Signatures = append(result.Signatures, DKIMSignatureResult{
			Domain: c.Domain,
			Valid:  c.Err == nil,
			// The library never accepts a signature of only a part of the text (l=),
			// and says so like a broken one. Nothing is known about such a letter.
			Broken: c.Err != nil && !dkim.IsTempFail(c.Err) && !dkim.IsPermFail(c.Err) &&
				!strings.Contains(c.Err.Error(), "body length"),
			CoversShown: !slices.ContainsFunc(needed, func(name string) bool { return !covered(name) }),
			CoversType:  covered("Content-Type"),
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
