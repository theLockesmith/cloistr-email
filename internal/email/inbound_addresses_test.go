package email

import (
	"slices"
	"testing"
)

// Words in To or Cc are never shown as if they were an address.
func TestOnlyAddressesAreRecipients(t *testing.T) {
	for line, want := range map[string][]string{
		"a@x.example, Bea <b@x.example>":                 {"a@x.example", "b@x.example"},
		`"Doe, Ann" <a@x.example>`:                       {"a@x.example"},
		"Account locked, call 555 0100":                  nil,
		"a@x.example, Account locked, Bea <b@x.example>": {"a@x.example", "b@x.example"},
		"a@x.example; b@x.example":                       {"a@x.example", "b@x.example"},
		"undisclosed-recipients:;":                       nil,
		"Friends: a@x.example, b@x.example;":             {"a@x.example", "b@x.example"},
		"":                                               nil,
	} {
		if got := parseAddressList(line); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}
