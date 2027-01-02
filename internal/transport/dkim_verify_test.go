package transport

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// What is said about real signed letters, as they arrive.
func TestDKIMOfReceivedMail(t *testing.T) {
	bank, evil := genDKIMSigner(t, "bank.example"), genDKIMSigner(t, "evil.example")
	keys := map[string]string{"bank.example": bank.GenerateDKIMDNSRecord(), "evil.example": evil.GenerateDKIMDNSRecord()}
	letter := func(from string) []byte {
		raw, err := newTestTransport(t).buildRawEmail(context.Background(), &Message{FromAddress: from, ToAddresses: []string{"bob@cloistr.xyz"}, Subject: "Your account", Body: "Hello"})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	signed := func(by *DKIMSigner, raw []byte) string {
		out, err := by.Sign(raw)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	const from = "info@bank.example"
	genuine := signed(bank, letter(from))
	type lookup = func(context.Context, string) ([]string, error)
	dns := func(_ context.Context, name string) ([]string, error) {
		for d, record := range keys {
			if strings.HasSuffix(strings.TrimSuffix(name, "."), "._domainkey."+d) {
				return []string{record}, nil
			}
		}
		return nil, &net.DNSError{IsNotFound: true}
	}
	fails := func(e *net.DNSError) lookup {
		return func(context.Context, string) ([]string, error) { return nil, e }
	}
	for name, c := range map[string]struct {
		mail           string
		dns            lookup
		signed, broken bool
	}{
		"genuine":                    {genuine, dns, true, false},
		"signed by somebody else":    {signed(evil, letter(from)), dns, false, false},
		"text changed":               {genuine + "Another line.\r\n", dns, false, true},
		"another subject on top":     {"Subject: Pay now\r\n" + genuine, dns, false, false},
		"another sender on top":      {"From: boss@bank.example\r\n" + genuine, dns, false, false},
		"another content type":       {"Content-Type: text/html\r\n" + genuine, dns, false, false},
		"no signature":               {string(letter(from)), dns, false, false},
		"DNS does not answer":        {genuine, fails(&net.DNSError{IsTimeout: true, IsTemporary: true}), false, false},
		"no key":                     {genuine, fails(&net.DNSError{IsNotFound: true}), false, false},
		"not a letter":               {"x", dns, false, false},
		"a hundred strangers before": {strings.Repeat("DKIM-Signature: v=1\r\n", 100) + genuine, dns, false, false},
	} {
		v := NewDKIMVerifier(zap.NewNop())
		lookups := 0
		v.lookupTXT = func(ctx context.Context, name string) ([]string, error) {
			lookups++
			return c.dns(ctx, name)
		}
		r := v.Verify(t.Context(), []byte(c.mail))
		if r.SignedFor(from) != c.signed || r.BrokenFor(from) != c.broken {
			t.Errorf("%s: signed %v, broken %v, want %v, %v (%+v)", name, r.SignedFor(from), r.BrokenFor(from), c.signed, c.broken, r)
		}
		if lookups > maxSignatures {
			t.Errorf("%s: %d DNS lookups", name, lookups)
		}
	}
}

type contextHandler func(ctx context.Context)

func (f contextHandler) HandleMessage(ctx context.Context, _ string, _ []string, _ []byte) error {
	f(ctx)
	return nil
}

// The server asks, hands the answer on, and takes the letter in whatever it is.
func TestInboundSaysWhoSigned(t *testing.T) {
	var got *DKIMVerificationResult
	s, _ := answerSession(contextHandler(func(ctx context.Context) { got = GetDKIMResult(ctx) }), nil, "a@example.org")
	v := NewDKIMVerifier(zap.NewNop())
	v.lookupTXT = func(context.Context, string) ([]string, error) { return nil, errors.New("down") }
	s.backend.server.dkimVerifier = v
	signed, err := genDKIMSigner(t, "example.org").Sign([]byte("From: a@example.org\r\nSubject: x\r\n\r\ny\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Data(strings.NewReader(string(signed))); err != nil || got == nil || len(got.Signatures) != 1 || got.Signatures[0].Domain != "example.org" {
		t.Errorf("%v, %+v", err, got)
	}
}
