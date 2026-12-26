package memory_test

import (
	"context"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/resolver"
	"github.com/shigeya/dnsdata-go/resolver/memory"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

// What an authentic NSEC or NSEC3 record proves, and what it does not
// (RFC 4035 §5.4, RFC 5155 §8, RFC 6840 §4). denialZones has every shape a
// denial depends on: signed and unsigned delegations, also below an empty
// non-terminal, a DNAME, wildcards, and names that do not exist.

const denialTLDZone = `$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.1
www A 192.0.2.10
www MX 10 mail.test.
x.ent A 192.0.2.3
*.w A 192.0.2.99
www.w A 192.0.2.11
www.w MX 10 mail.test.
u.w NS ns.u.test.
*.wc CNAME www.child.test.
d DNAME child.test.
u NS ns.u.test.
ns.u A 192.0.2.60
v.vent NS ns.u.test.
al CNAME www.child.test.
au CNAME www.u.test.
ad CNAME www.d.test.
child NS ns.child.test.
ns.child A 192.0.2.50
s.deep NS ns.child.test.
`

const denialChildZone = `$TTL 3600
@ SOA ns.child.test. hostmaster.child.test. 1 7200 3600 1209600 300
@ NS ns.child.test.
@ A 192.0.2.51
www A 192.0.2.52
sub NS ns.u.test.
`

// denialZones is the root, test., and its signed children child.test. and
// s.deep.test., all signed with the same kind of denial.
type denialZones struct {
	wildcardProof
}

func buildDenialZones(t *testing.T, nsec3 *signer.NSEC3Options) denialZones {
	t.Helper()
	opts := signer.Options{Inception: inception, Expiration: expiration, NSEC3: nsec3}
	rootK := fixedKey(t, ".", "root-ksk", signer.FlagsKSK)
	tldK := fixedKey(t, "test.", "test-ksk", signer.FlagsKSK)
	zones := []memory.Option{}
	dsRecords := ""
	for _, apex := range []string{"child.test.", "s.deep.test."} {
		k := fixedKey(t, apex, "denial-"+apex, signer.FlagsKSK)
		dsRecords += apex + " 3600 DS " + ds(t, k) + "\n"
		child := readZone(t, "$ORIGIN "+apex+"\n"+denialChildZone)
		zones = append(zones, memory.WithZone(apex, signWith(t, child, apex, []*signer.Key{k}, opts)))
	}
	root := readZone(t, `. 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
unsigned. 86400 NS ns.test.
test. 86400 NS ns.test.
test. 86400 DS `+ds(t, tldK)+"\n")
	tld := signWith(t, readZone(t, denialTLDZone+dsRecords), "test.", []*signer.Key{tldK}, opts)
	zones = append(zones,
		memory.WithZone(".", signWith(t, root, ".", []*signer.Key{rootK}, opts)),
		memory.WithZone("test.", tld))
	a, err := memory.New(zones...)
	if err != nil {
		t.Fatal(err)
	}
	return denialZones{wildcardProof{auth: a, tld: tld, rootKSK: rootK}}
}

// outcome is a verdict and, for Insecure and Bogus, the reason code and
// the name it was decided at.
func outcome(res *verifier.Result) string {
	switch res.Verdict {
	case verifier.VerdictInsecure:
		return "insecure " + res.ReasonCode + " " + res.InsecureAt
	case verifier.VerdictBogus:
		return "bogus " + res.ReasonCode + " " + res.BogusAt
	}
	return res.Verdict.String()
}

const (
	isSecure   = "secure"
	isNoData   = "secure-nodata"
	isNXDomain = "secure-nxdomain"
	isUnproven = "indeterminate"
)

// TestDenialProof_HonestAnswers: the outcome of the authority's own
// answers, for each kind of denial and with either cut discovery. Under
// Opt-Out a name whose next closer name is only covered is Insecure
// (RFC 5155 §9.2).
func TestDenialProof_HonestAnswers(t *testing.T) {
	const noDS, optOut = "insecure no-ds ", "insecure opt-out "
	// bySigner is the outcome with CutBySigner where it differs.
	cases := []struct {
		qname                         string
		qtype                         uint16
		nsec, nsec3, optOut, bySigner string
	}{
		{"www.test.", types.TypeA, isSecure, isSecure, isSecure, ""},
		{"www.test.", types.TypeTXT, isNoData, isNoData, isNoData, ""},
		{"www.test.", types.TypeDS, isNoData, isNoData, isNoData, ""},
		{"nope.test.", types.TypeA, isNXDomain, isNXDomain, optOut + "nope.test.", ""},
		{"a.nope.test.", types.TypeA, isNXDomain, isNXDomain, optOut + "nope.test.", ""},
		{"nope.test.", types.TypeDS, isNXDomain, isNXDomain, optOut + "nope.test.", ""},
		{"a.www.test.", types.TypeA, isNXDomain, isNXDomain, optOut + "a.www.test.", ""},
		// Empty non-terminals.
		{"ent.test.", types.TypeA, isNoData, isNoData, isNoData, ""},
		{"ent.test.", types.TypeDS, isNoData, isNoData, isNoData, ""},
		{"x.ent.test.", types.TypeA, isSecure, isSecure, isSecure, ""},
		{"y.ent.test.", types.TypeA, isNXDomain, isNXDomain, optOut + "y.ent.test.", ""},
		{"deep.test.", types.TypeA, isNoData, isNoData, isNoData, ""},
		{"vent.test.", types.TypeA, isNoData, isNoData, optOut + "vent.test.", ""},
		{"y.vent.test.", types.TypeA, isNXDomain, isNXDomain, optOut + "vent.test.", ""},
		// Wildcards.
		{"w.test.", types.TypeA, isNoData, isNoData, isNoData, ""},
		{"q.w.test.", types.TypeA, isSecure, isSecure, optOut + "q.w.test.", ""},
		{"r.q.w.test.", types.TypeA, isSecure, isSecure, optOut + "q.w.test.", ""},
		{"q.w.test.", types.TypeMX, isNoData, isNoData, optOut + "q.w.test.", ""},
		{"q.w.test.", types.TypeDS, isNoData, isNoData, optOut + "q.w.test.", ""},
		{"*.w.test.", types.TypeA, isSecure, isSecure, isSecure, ""},
		{"*.w.test.", types.TypeMX, isNoData, isNoData, isNoData, ""},
		{"a.www.w.test.", types.TypeA, isNXDomain, isNXDomain, optOut + "a.www.w.test.", ""},
		{"q.wc.test.", types.TypeA, isSecure, isSecure, optOut + "q.wc.test.", ""},
		{"r.q.wc.test.", types.TypeA, isSecure, isSecure, optOut + "q.wc.test.", ""},
		{"q.wc.test.", types.TypeMX, isNoData, isNoData, optOut + "q.wc.test.", ""},
		// Aliases.
		{"d.test.", types.TypeA, isNoData, isNoData, isNoData, ""},
		{"d.test.", types.TypeDNAME, isSecure, isSecure, isSecure, ""},
		{"www.d.test.", types.TypeA, isSecure, isSecure, isSecure, ""},
		{"www.d.test.", types.TypeMX, isNoData, isNoData, isNoData, ""},
		{"nope.d.test.", types.TypeA, isNXDomain, isNXDomain, optOut + "nope.child.test.", ""},
		{"al.test.", types.TypeA, isSecure, isSecure, isSecure, ""},
		{"ad.test.", types.TypeA, isSecure, isSecure, isSecure, ""},
		{"au.test.", types.TypeA, noDS + "u.test.", noDS + "u.test.", optOut + "u.test.", ""},
		// Signed delegations.
		{"child.test.", types.TypeA, isSecure, isSecure, isSecure, ""},
		{"child.test.", types.TypeNS, isSecure, isSecure, isSecure, ""},
		{"child.test.", types.TypeMX, isNoData, isNoData, isNoData, ""},
		{"child.test.", types.TypeDS, "bogus no-rrsig child.test.", "bogus no-rrsig child.test.", "bogus no-rrsig child.test.", isSecure},
		{"www.child.test.", types.TypeA, isSecure, isSecure, isSecure, ""},
		{"www.child.test.", types.TypeMX, isNoData, isNoData, isNoData, ""},
		{"nope.child.test.", types.TypeA, isNXDomain, isNXDomain, optOut + "nope.child.test.", ""},
		{"www.s.deep.test.", types.TypeA, isSecure, isSecure, isSecure, ""},
		{"nope.s.deep.test.", types.TypeA, isNXDomain, isNXDomain, optOut + "nope.s.deep.test.", ""},
		// Unsigned delegations.
		{"u.test.", types.TypeA, noDS + "u.test.", noDS + "u.test.", optOut + "u.test.", ""},
		{"u.test.", types.TypeNS, noDS + "u.test.", noDS + "u.test.", optOut + "u.test.", ""},
		{"u.test.", types.TypeDS, noDS + "u.test.", noDS + "u.test.", optOut + "u.test.", ""},
		{"a.b.u.test.", types.TypeA, noDS + "u.test.", noDS + "u.test.", optOut + "u.test.", ""},
		{"v.vent.test.", types.TypeA, noDS + "v.vent.test.", noDS + "v.vent.test.", optOut + "vent.test.", ""},
		{"a.u.w.test.", types.TypeA, noDS + "u.w.test.", noDS + "u.w.test.", optOut + "u.w.test.", ""},
		{"a.sub.child.test.", types.TypeA, noDS + "sub.child.test.", noDS + "sub.child.test.", optOut + "sub.child.test.", ""},
		// The root and the names below it. With NSEC, a name whose closest
		// encloser is the root is not proven absent.
		{".", types.TypeNS, isSecure, isSecure, isSecure, ""},
		{".", types.TypeMX, isNoData, isNoData, isNoData, ""},
		{".", types.TypeDS, isNoData, isNoData, isNoData, ""},
		{"test.", types.TypeSOA, isSecure, isSecure, isSecure, ""},
		{"test.", types.TypeMX, isNoData, isNoData, isNoData, ""},
		{"nope.", types.TypeA, isUnproven, isNXDomain, optOut + "nope.", ""},
		{"a.nope.", types.TypeA, isUnproven, isNXDomain, optOut + "nope.", ""},
		{"unsigned.", types.TypeA, noDS + "unsigned.", noDS + "unsigned.", optOut + "unsigned.", ""},
		{"www.unsigned.", types.TypeA, noDS + "unsigned.", noDS + "unsigned.", optOut + "unsigned.", ""},
	}
	for i, kind := range denialKinds {
		z := buildDenialZones(t, kind.nsec3)
		for _, m := range containModes {
			for _, tc := range cases {
				want := []string{tc.nsec, tc.nsec3, tc.optOut}[i]
				if m.mode == verifier.CutBySigner && tc.bySigner != "" {
					want = tc.bySigner
				}
				got := outcome(z.validate(t, z.auth, m.mode, tc.qname, tc.qtype))
				if got != want {
					t.Errorf("%s %s %s %s: %s, want %s", kind.name, m.name, tc.qname, types.RRTypeName(tc.qtype), got, want)
				}
			}
		}
	}
}

// isRejected reports whether outcome denies nothing: neither a proven
// answer nor an insecure delegation.
func isRejected(outcome string) bool {
	return outcome == isUnproven || strings.HasPrefix(outcome, "bogus ")
}

// TestDenialProof_ParentDoesNotDenyBelowTheCut: the NSEC / NSEC3 of a
// delegation point or of a DNAME owner says nothing about the names below
// it, nor, for a delegation, about the types at it other than DS (RFC 6840
// §4.1, RFC 5155 §8.3). Every denial record of test. is presented for
// names that exist, with the DS and DNAME answers left out.
func TestDenialProof_ParentDoesNotDenyBelowTheCut(t *testing.T) {
	cases := []struct {
		qname string
		qtype uint16
	}{
		{"child.test.", types.TypeA},
		{"child.test.", types.TypeNS},
		{"www.child.test.", types.TypeA},
		{"s.deep.test.", types.TypeA},
		{"www.s.deep.test.", types.TypeA},
		{"www.d.test.", types.TypeA},
	}
	for _, kind := range denialKinds[:2] {
		z := buildDenialZones(t, kind.nsec3)
		for _, m := range containModes {
			for _, tc := range cases {
				r := scripted{a: z.auth, name: tc.qname, qtype: tc.qtype, records: z.denials(), noDS: true}
				got := outcome(z.validate(t, r, m.mode, tc.qname, tc.qtype))
				if !isRejected(got) {
					t.Errorf("%s %s %s %s: %s", kind.name, m.name, tc.qname, types.RRTypeName(tc.qtype), got)
				}
			}
		}
	}
}

// onceDS answers the first DS query for name from the authority and later
// ones with the DS denial that name's own zone would give.
type onceDS struct {
	a      *memory.Authority
	name   string
	denial []*zone.ResourceRecord
	asked  *int
}

func (r onceDS) Query(ctx context.Context, name string, qtype uint16) (resolver.Response, error) {
	if name == r.name && qtype == types.TypeDS {
		*r.asked++
		if *r.asked > 1 {
			return resolver.Response{Records: r.denial}, nil
		}
	}
	return r.a.Query(ctx, name, qtype)
}

// TestDenialProof_ChildDoesNotDenyItsDS: the NSEC / NSEC3 at a zone's own
// apex (SOA bit set) says nothing about its DS, which is in the parent
// (RFC 4035 §5.2, RFC 5155 §8.9).
func TestDenialProof_ChildDoesNotDenyItsDS(t *testing.T) {
	for _, kind := range denialKinds {
		z := buildDenialZones(t, kind.nsec3)
		for _, m := range containModes {
			apex, err := z.auth.Query(context.Background(), "child.test.", types.TypeMX)
			if err != nil {
				t.Fatal(err)
			}
			asked := 0
			r := onceDS{a: z.auth, name: "child.test.", denial: apex.Records, asked: &asked}
			if m.mode == verifier.CutBySigner {
				// The one DS lookup is the answer itself.
				asked = 1
			}
			if got := outcome(z.validate(t, r, m.mode, "child.test.", types.TypeDS)); !isRejected(got) {
				t.Errorf("%s %s: %s", kind.name, m.name, got)
			}
		}
	}
}
