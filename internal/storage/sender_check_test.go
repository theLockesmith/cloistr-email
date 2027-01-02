package storage

import (
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/transport"
)

const from = "Ann@from.example.com"

func spf(r transport.SPFResult, domain string) *transport.SPFCheckResult {
	return &transport.SPFCheckResult{Result: r, Domain: domain}
}

func dkim(sigs ...transport.DKIMSignatureResult) *transport.DKIMVerificationResult {
	return &transport.DKIMVerificationResult{Signatures: sigs}
}

func TestComputeSenderCheck(t *testing.T) {
	good := func(d string) transport.DKIMSignatureResult {
		return transport.DKIMSignatureResult{Domain: d, Valid: true, CoversShown: true}
	}
	broken := func(d string) transport.DKIMSignatureResult {
		return transport.DKIMSignatureResult{Domain: d, Broken: true, CoversShown: true}
	}
	own := "from.example.com"
	twice := dkim(good(own))
	twice.Ambiguous = true
	for name, c := range map[string]struct {
		nostr bool
		spf   *transport.SPFCheckResult
		dkim  *transport.DKIMVerificationResult
		want  string
	}{
		"nostr wins":                         {true, spf(transport.SPFFail, own), dkim(broken(own)), "nostr"},
		"signed by its domain":               {false, nil, dkim(good(own)), "domain"},
		"signed by the domain above":         {false, nil, dkim(good("Example.com")), "domain"},
		"signed by its domain and another":   {false, nil, dkim(good("list.example"), good(own)), "domain"},
		"signed, sent by another server":     {false, spf(transport.SPFFail, own), dkim(good(own)), "domain"},
		"sent by its server":                 {false, spf(transport.SPFPass, own), nil, "server"},
		"SIGNED BY A STRANGER":               {false, nil, dkim(good("evil.example")), "none"},
		"signed by a look-alike":             {false, nil, dkim(good("om")), "none"},
		"signed by a name that ends alike":   {false, nil, dkim(good("m.example.com")), "none"},
		"signed by a domain below":           {false, nil, dkim(good("a.from.example.com")), "none"},
		"SENT BY A STRANGER'S SERVER":        {false, spf(transport.SPFPass, "evil.example"), nil, "none"},
		"a header line twice":                {false, nil, twice, "none"},
		"what is shown is not signed":        {false, nil, dkim(transport.DKIMSignatureResult{Domain: own, Valid: true}), "none"},
		"changed on the way":                 {false, nil, dkim(broken(own)), "failed"},
		"changed and signed by a list":       {false, nil, dkim(broken(own), good("list.example")), "none"},
		"a stranger's broken signature":      {false, nil, dkim(broken("evil.example")), "none"},
		"no key to be found":                 {false, nil, dkim(transport.DKIMSignatureResult{Domain: own}), "none"},
		"its domain refuses the server":      {false, spf(transport.SPFFail, own), nil, "failed"},
		"its domain half refuses the server": {false, spf(transport.SPFSoftFail, own), nil, "failed"},
		"a stranger's refuses the server":    {false, spf(transport.SPFFail, "evil.example"), nil, "none"},
		"SPF: DNS did not answer":            {false, spf(transport.SPFTempError, own), nil, "none"},
		"SPF: a rule nobody can read":        {false, spf(transport.SPFPermError, own), nil, "none"},
		"no opinion":                         {false, spf(transport.SPFNeutral, own), dkim(), "none"},
		"nothing checked":                    {false, nil, nil, "none"},
	} {
		if got := ComputeSenderCheck(c.nostr, c.spf, c.dkim, from); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
