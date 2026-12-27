package memory_test

import (
	"context"
	"slices"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/resolver"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

// Queries of the types that are about the queried name itself: CNAME, the
// types next to a CNAME, *, and NSEC at a zone cut.

// without answers as a does, leaving out the records drop selects.
func without(a verifier.Resolver, drop func(*zone.ResourceRecord) bool) verifier.Resolver {
	return verifier.ResolverFunc(func(ctx context.Context, name string, qtype uint16) (resolver.Response, error) {
		resp, err := a.Query(ctx, name, qtype)
		kept := slices.DeleteFunc(slices.Clone(resp.Records), drop)
		return resolver.Response{Records: kept, RCode: resp.RCode}, err
	})
}

// TestQueryType_AliasOwner: at the owner of a CNAME, a query for * is not
// restarted at the target (RFC 1034 §3.6.2), and one for a type that is
// next to a CNAME (RFC 4035 §2.5) is answered from the type bitmap.
func TestQueryType_AliasOwner(t *testing.T) {
	for _, kind := range denialKinds {
		z := buildDenialZones(t, kind.nsec3)
		nsec, wildNSEC := isSecure, isSecure
		if kind.nsec3 != nil {
			nsec, wildNSEC = isNoData, isNoData
		}
		if kind.optOut {
			wildNSEC = "insecure opt-out q.wc.test."
		}
		cases := []struct {
			qname   string
			qtype   uint16
			want    string
			aliases int
		}{
			{"al.test.", types.TypeCNAME, isSecure, 0},
			{"al.test.", types.TypeNSEC, nsec, 0},
			{"q.wc.test.", types.TypeNSEC, wildNSEC, 0},
			{"al.test.", typeANY, isUnproven, 0},
			{"an.test.", typeANY, isUnproven, 0},
			{"an.test.", typeFirstMeta, isUnproven, 0},
			{"an.test.", types.TypeCNAME, isSecure, 0},
			{"al.test.", types.TypeA, isSecure, 1},
		}
		for _, m := range containModes {
			for _, tc := range cases {
				res := z.validate(t, z.auth, m.mode, tc.qname, tc.qtype)
				if got := outcome(res); got != tc.want || len(res.Aliases) != tc.aliases {
					t.Errorf("%s %s %s %s: %s, %d aliases, want %s, %d", kind.name, m.name, tc.qname,
						types.RRTypeName(tc.qtype), got, len(res.Aliases), tc.want, tc.aliases)
				}
			}
		}
	}
}

// TestQueryType_WildcardCNAMEUnderOptOut: the answer from a wildcard CNAME
// has the NSEC3 covering the next closer name, not the one matching the
// closest encloser (RFC 5155 §7.2.6), so a name in an Opt-Out span is found
// Insecure (§9.2) when the CNAME is verified as an expansion, and is
// Indeterminate for the types that are not decided from the CNAME. Both cut
// discoveries give the same Result.
func TestQueryType_WildcardCNAMEUnderOptOut(t *testing.T) {
	z := buildDenialZones(t, &signer.NSEC3Options{OptOut: true})
	const insecure = "insecure opt-out q.wc.test."
	for qtype, want := range map[uint16]string{
		types.TypeA: insecure, types.TypeMX: insecure, types.TypeDS: insecure,
		types.TypeRRSIG: isUnproven, typeANY: isUnproven, typeAXFR: isUnproven,
	} {
		for _, qname := range []string{"q.wc.test.", "r.q.wc.test."} {
			byLabel := z.validate(t, z.auth, verifier.CutByLabel, qname, qtype)
			bySigner := z.validate(t, z.auth, verifier.CutBySigner, qname, qtype)
			if got := outcome(byLabel); got != want {
				t.Errorf("%s %s: %s, want %s", qname, types.RRTypeName(qtype), got, want)
			}
			if got, want := withoutEvidence(t, bySigner), withoutEvidence(t, byLabel); got != want {
				t.Errorf("%s %s: CutBySigner result\n%s\nwant (CutByLabel)\n%s", qname, types.RRTypeName(qtype), got, want)
			}
		}
	}
}

// TestQueryType_CNAMEBelowDNAME: a name below a DNAME has a CNAME, the
// synthesised one (RFC 6672 §3.1), so a query for the CNAME is not about
// the DNAME's target, and nothing there denies it. The synthesised CNAME
// has no RRSIG, so it is not Secure either.
func TestQueryType_CNAMEBelowDNAME(t *testing.T) {
	isSynthesised := func(rr *zone.ResourceRecord) bool {
		return rr.Type == types.TypeCNAME && (rr.Label == "www.d.test." || rr.Label == "nope.d.test.")
	}
	isSig := func(rr *zone.ResourceRecord) bool { return rr.Type == types.TypeRRSIG && rr.Label == "d.test." }
	for _, kind := range denialKinds {
		z := buildDenialZones(t, kind.nsec3)
		answers := map[string]struct {
			r        verifier.Resolver
			wantCode string
		}{
			"as it is":               {z.auth, ""},
			"without the CNAME":      {without(z.auth, isSynthesised), ""},
			"without the signatures": {without(z.auth, isSig), verifier.CodeNoRRSIG},
		}
		for _, m := range containModes {
			for _, qname := range []string{"www.d.test.", "nope.d.test."} {
				for what, a := range answers {
					want := verifier.VerdictIndeterminate
					if a.wantCode != "" {
						want = verifier.VerdictBogus
					}
					res := z.validate(t, a.r, m.mode, qname, types.TypeCNAME)
					if res.Verdict != want || res.ReasonCode != a.wantCode || len(res.Aliases) != 0 {
						t.Errorf("%s %s %s CNAME %s: %s, %d aliases, want %s %s, none", kind.name, m.name, qname, what,
							outcome(res), len(res.Aliases), want, a.wantCode)
					}
				}
			}
		}
	}
}

// TestQueryType_NSECAtZoneCut: a server of both zones may answer a query
// for the NSEC at a zone cut with the parent's record, the child's, or
// both (RFC 4035 §3). The parent's does not list the types at the name,
// so it is not the Secure answer.
func TestQueryType_NSECAtZoneCut(t *testing.T) {
	z := buildDenialZones(t, nil)
	child, err := z.auth.Query(context.Background(), "child.test.", types.TypeNSEC)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range containModes {
		if got := outcome(z.validate(t, z.auth, m.mode, "child.test.", types.TypeNSEC)); got != isSecure {
			t.Errorf("%s child.test. NSEC of the child: %s", m.name, got)
		}
		for _, tc := range []struct{ qname, want string }{
			{"child.test.", isUnproven},
			{"u.test.", "insecure no-ds u.test."},
		} {
			parents := slices.DeleteFunc(z.denials(), func(rr *zone.ResourceRecord) bool { return rr.Label != tc.qname })
			answers := map[string][]*zone.ResourceRecord{"parent's": parents}
			if tc.qname == "child.test." {
				answers["both"] = joined(child.Records, parents)
			}
			for what, records := range answers {
				r := scripted{a: z.auth, name: tc.qname, qtype: types.TypeNSEC, records: records}
				if got := outcome(z.validate(t, r, m.mode, tc.qname, types.TypeNSEC)); got != tc.want {
					t.Errorf("%s %s NSEC, %s: %s, want %s", m.name, tc.qname, what, got, tc.want)
				}
				// Without the DS answers the walk stays in the parent.
				r.noDS = true
				if got := outcome(z.validate(t, r, m.mode, tc.qname, types.TypeNSEC)); got != tc.want && got != isUnproven {
					t.Errorf("%s %s NSEC, %s, no DS: %s, want %s or %s", m.name, tc.qname, what, got, tc.want, isUnproven)
				}
			}
		}
	}
}
