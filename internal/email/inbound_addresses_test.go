package email

import (
	"slices"
	"testing"

	"go.uber.org/zap"
)

// Words in To or Cc are never shown as if they were an address.
func TestOnlyAddressesAreRecipients(t *testing.T) {
	for line, want := range map[string][]string{
		"a@x.example, Bea <b@x.example>":                      {"a@x.example", "b@x.example"},
		`"Doe, Ann" <a@x.example>`:                            {"a@x.example"},
		"Account locked, call 555 0100":                       nil,
		"a@x.example, Account locked, Bea <b@x.example>":      {"a@x.example", "b@x.example"},
		"a@x.example; b@x.example":                            {"a@x.example", "b@x.example"},
		"undisclosed-recipients:;":                            nil,
		"Friends: a@x.example, b@x.example;":                  {"a@x.example", "b@x.example"},
		"":                                                    nil,
		`"Account locked, call 555 0100"@x.example`:           nil,
		`a@x.example, "call 555 0100"@x.example, b@x.example`: {"a@x.example", "b@x.example"},
		`a@x.example, call us, "call 555 0100"@x.example`:     {"a@x.example"},
		"first.last+tag@x.example, o'brien@x.example":         {"first.last+tag@x.example", "o'brien@x.example"},
	} {
		if got := parseAddressList(line); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}

// The sender is always shown; words in quotes keep them.
func TestSenderInQuotes(t *testing.T) {
	p := &InboundProcessor{logger: zap.NewNop()}
	for from, want := range map[string]string{
		`Ann <ann@x.example>`:                "ann@x.example",
		`"Your bank, call 555"@evil.example`: `"Your bank, call 555"@evil.example`,
	} {
		got, err := p.parseMessage([]byte("From: " + from + "\r\nSubject: s\r\n\r\nb\r\n"))
		if err != nil || got.From != want {
			t.Errorf("%s: %q, %v, want %q", from, got.From, err, want)
		}
	}
}
