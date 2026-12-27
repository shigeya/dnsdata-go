package verifier

import (
	"fmt"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/zone"
)

// sigCheckZone returns a zone that reads RRSIGs with parse, and holds rrs.
func sigCheckZone(parse zone.HandlerFactory, rrs ...*zone.ResourceRecord) *dnssec.Zone {
	reg := zone.NewRegistry()
	dnssec.RegisterHandlersInto(reg)
	reg.Register(types.TypeRRSIG, parse)
	z := dnssec.NewZone()
	z.SetRegistry(reg)
	for _, rr := range rrs {
		z.AddRR(rr)
	}
	return z
}

// An RRSIG that no check was made of does not verify, and more outcomes than
// RRSIGs do no harm: the outcomes are found by content, not by position.
func TestSigChecker_OutcomesThatDoNotMatch(t *testing.T) {
	const owner = "www.example."
	read := func(rr *zone.ResourceRecord, value string) zone.RecordHandler {
		sig, err := dnssec.ParseRRSig(rr, value)
		if err != nil {
			return nil
		}
		return sig
	}
	unread := func(*zone.ResourceRecord, string) zone.RecordHandler { return nil }
	records := func(rrtype uint16) []*zone.ResourceRecord {
		out := []*zone.ResourceRecord{{Label: owner, TTL: 60, Class: 1, Type: types.TypeTXT, Value: `"x"`}}
		for i := range 3 {
			value := fmt.Sprintf("%s 13 2 60 2000000000 1 %d example. AAAA", types.RRTypeName(rrtype), i)
			out = append(out, &zone.ResourceRecord{Label: owner, TTL: 60, Class: 1, Type: types.TypeRRSIG, Value: value})
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		inside zone.HandlerFactory // of the zone the checks are made in
		rrtype uint16
	}{
		{"none", unread, types.TypeTXT},
		// The RRSIGs are both what is covered and what covers it.
		{"each twice", read, types.TypeRRSIG},
	} {
		s := newSigChecker(func() *dnssec.Zone { return sigCheckZone(tc.inside) })
		z := sigCheckZone(read, records(tc.rrtype)...)
		c := s.check(z, "example.", owner, tc.rrtype, dnssec.KeyModeNone)
		if len(c.results) != 3 || len(c.verified) != 0 {
			t.Errorf("%s: %d outcomes, %d verified, want 3 and none", tc.name, len(c.results), len(c.verified))
		}
		for _, r := range c.results {
			if r.Status == dnssec.SigVerified {
				t.Errorf("%s: %s verified", tc.name, r.RRSig.ValueString())
			}
		}
	}
}
