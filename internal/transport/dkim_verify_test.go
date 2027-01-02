package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"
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
		if strings.HasPrefix(name, "part._domainkey.bank.example") {
			return []string{keys["part.bank.example"]}, nil
		}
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
	// unsigned is a good signature of the bank that leaves one header line out.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keys["part.bank.example"] = "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)
	unsigned := func(leave string) string {
		names := slices.DeleteFunc([]string{"From", "To", "Date", "Subject", "Content-Type"}, func(n string) bool { return n == leave })
		var out bytes.Buffer
		if err := dkim.Sign(&out, bytes.NewReader(letter(from)), &dkim.SignOptions{Domain: "bank.example", Selector: "part", Signer: key, HeaderKeys: names}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	lineOf := func(letter, name string) string {
		i := strings.Index(letter, "\r\n"+name+": ") + 2
		return letter[i : i+strings.Index(letter[i:], "\r\n")]
	}
	retyped := func(kind string) string {
		l := unsigned("Content-Type")
		return strings.Replace(l, lineOf(l, "Content-Type"), "Content-Type: "+kind, 1)
	}
	toReplaced := unsigned("To")
	toReplaced = strings.Replace(toReplaced, lineOf(toReplaced, "To"), "To: Account locked, call 555 0100", 1)
	file := func() string {
		raw := "From: " + from + "\r\nTo: bob@cloistr.xyz\r\nSubject: Scan\r\nContent-Type: application/pdf; name=\"scan.pdf\"\r\n\r\nJVBERg==\r\n"
		var out bytes.Buffer
		if err := dkim.Sign(&out, strings.NewReader(raw), &dkim.SignOptions{Domain: "bank.example", Selector: "part", Signer: key, HeaderKeys: []string{"From", "To", "Subject", "Content-Type"}}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	for name, c := range map[string]struct {
		mail           string
		dns            lookup
		signed, broken bool
	}{
		"genuine":                              {genuine, dns, true, false},
		"signed by somebody else":              {signed(evil, letter(from)), dns, false, false},
		"signed only in part (l=)":             {strings.Replace(genuine, "; d=bank.example", "; l=3; d=bank.example", 1), dns, false, false},
		"subject not signed":                   {unsigned("Subject"), dns, false, false},
		"type not signed, as by Proton":        {unsigned("Content-Type"), dns, true, false},
		"made one file with words as a name":   {retyped(`application/pdf; name="Account locked, call 555 0100.pdf"`), dns, false, false},
		"made one file, named by another line": {"Content-Disposition: attachment; filename=\"Account locked.pdf\"\r\n" + retyped("application/pdf"), dns, false, false},
		"words in an added Cc":                 {"Cc: Account locked, call 555 0100\r\n" + unsigned("Content-Type"), dns, false, false},
		"words instead of To":                  {toReplaced, dns, false, false},
		"a signed file":                        {file(), dns, true, false},
		"a signed file, name added":            {"Content-Disposition: attachment; filename=\"Account locked.pdf\"\r\n" + file(), dns, false, false},
		"text changed":                         {genuine + "Another line.\r\n", dns, false, true},
		"another subject on top":               {"Subject: Pay now\r\n" + genuine, dns, false, false},
		"another sender on top":                {"From: boss@bank.example\r\n" + genuine, dns, false, false},
		"another content type":                 {"Content-Type: text/html\r\n" + genuine, dns, false, false},
		"no signature":                         {string(letter(from)), dns, false, false},
		"DNS does not answer":                  {genuine, fails(&net.DNSError{IsTimeout: true, IsTemporary: true}), false, false},
		"no key":                               {genuine, fails(&net.DNSError{IsNotFound: true}), false, false},
		"not a letter":                         {"x", dns, false, false},
		"a hundred strangers before":           {strings.Repeat("DKIM-Signature: v=1\r\n", 100) + genuine, dns, false, false},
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
