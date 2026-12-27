package memory_test

import (
	"context"
	"encoding/base32"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec"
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
s.*.we A 192.0.2.12
d DNAME child.test.
u NS ns.u.test.
ns.u A 192.0.2.60
v.vent NS ns.u.test.
al CNAME www.child.test.
an CNAME nope.child.test.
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
		// A wildcard that is an empty non-terminal exists (RFC 4592 §2.2.2),
		// so the names it applies to have no data but are not NXDOMAIN.
		{"q.we.test.", types.TypeA, isNoData, isNoData, optOut + "q.we.test.", ""},
		{"r.q.we.test.", types.TypeA, isNoData, isNoData, optOut + "q.we.test.", ""},
		{"*.we.test.", types.TypeA, isNoData, isNoData, isNoData, ""},
		{"s.*.we.test.", types.TypeA, isSecure, isSecure, isSecure, ""},
		{"r.*.we.test.", types.TypeA, isNXDomain, isNXDomain, optOut + "r.*.we.test.", ""},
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
		// The DS is data of the parent (RFC 4035 §2.4).
		{"child.test.", types.TypeDS, isSecure, isSecure, isSecure, ""},
		{"s.deep.test.", types.TypeDS, isSecure, isSecure, isSecure, ""},
		{"test.", types.TypeDS, isSecure, isSecure, isSecure, ""},
		// An RRSIG is not signed itself (RFC 4035 §2.2).
		{"www.test.", types.TypeRRSIG, isUnproven, isUnproven, isUnproven, ""},
		{"child.test.", types.TypeRRSIG, isUnproven, isUnproven, isUnproven, ""},
		{"www.child.test.", types.TypeRRSIG, isUnproven, isUnproven, isUnproven, ""},
		{".", types.TypeRRSIG, isUnproven, isUnproven, isUnproven, ""},
		{"nope.test.", types.TypeRRSIG, isNXDomain, isNXDomain, optOut + "nope.test.", ""},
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
		// The root and the names below it, whose closest encloser it may be.
		{".", types.TypeNS, isSecure, isSecure, isSecure, ""},
		{".", types.TypeMX, isNoData, isNoData, isNoData, ""},
		{".", types.TypeDS, isNoData, isNoData, isNoData, ""},
		{"test.", types.TypeSOA, isSecure, isSecure, isSecure, ""},
		{"test.", types.TypeMX, isNoData, isNoData, isNoData, ""},
		{"nope.", types.TypeA, isNXDomain, isNXDomain, optOut + "nope.", ""},
		{"a.nope.", types.TypeA, isNXDomain, isNXDomain, optOut + "nope.", ""},
		{"zz.", types.TypeA, isNXDomain, isNXDomain, optOut + "zz.", ""},
		{"nope.", types.TypeDS, isNXDomain, isNXDomain, optOut + "nope.", ""},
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

// TestDenialProof_OptOutNeedsClosestEncloser: an Opt-Out NSEC3 shows a
// possible unsigned delegation only at the next closer name of a closest
// encloser that is itself proven (RFC 5155 §8.6, §8.9). Names below a
// signed delegation, or below a DNAME, are not made Insecure by a record
// of the parent that happens to cover their hash. The answer is unsigned
// data; every denial record of test. comes with the DS answers, with the
// answer, or with both.
func TestDenialProof_OptOutNeedsClosestEncloser(t *testing.T) {
	z := buildDenialZones(t, &signer.NSEC3Options{OptOut: true})
	for _, qname := range []string{"www.child.test.", "a.b.child.test.", "www.s.deep.test.", "www.d.test."} {
		forged := []*zone.ResourceRecord{{Label: qname, TTL: 60, Class: 1, Type: types.TypeA, Value: "203.0.113.66"}}
		for what, r := range map[string]scripted{
			"with the DS answers": {records: forged, dsRecords: z.denials()},
			"with the answer":     {records: joined(forged, z.denials())},
			"with both":           {records: joined(forged, z.denials()), dsRecords: z.denials()},
			"without an answer":   {records: z.denials(), dsRecords: z.denials()},
		} {
			r.a, r.name, r.qtype, r.noDS = z.auth, qname, types.TypeA, true
			for _, m := range containModes {
				if got := outcome(z.validate(t, r, m.mode, qname, types.TypeA)); !isRejected(got) {
					t.Errorf("%s %s %s: %s", m.name, qname, what, got)
				}
			}
		}
	}
}

// TestDenialProof_OptOutSpanIsInsecure: when the NSEC3 that covers the
// next closer name has the Opt-Out flag, an unsigned delegation may be
// there, so neither a wildcard answer nor a denial is Secure (RFC 5155
// §9.2), also when the DS answers do not carry the NSEC3.
func TestDenialProof_OptOutSpanIsInsecure(t *testing.T) {
	z := buildDenialZones(t, &signer.NSEC3Options{OptOut: true})
	wild := func(as string) []*zone.ResourceRecord {
		rrset, sigs := z.relabelledN(t, "*.w.test.", types.TypeA, as, 1)
		return joined(rrset, sigs, z.denials())
	}
	alias, sigs := z.relabelledN(t, "*.wc.test.", types.TypeCNAME, "q.wc.test.", 1)
	cases := []struct {
		what, qname string
		qtype       uint16
		records     []*zone.ResourceRecord
		at          string
	}{
		{"wildcard at an unsigned delegation", "u.w.test.", types.TypeA, wild("u.w.test."), "u.w.test."},
		{"wildcard below an unsigned delegation", "a.u.w.test.", types.TypeA, wild("a.u.w.test."), "u.w.test."},
		{"wildcard at a name that does not exist", "q.w.test.", types.TypeA, wild("q.w.test."), "q.w.test."},
		{"wildcard CNAME", "q.wc.test.", types.TypeA, joined(alias, sigs, z.denials()), "q.wc.test."},
		{"NXDOMAIN at an unsigned delegation", "u.test.", types.TypeA, z.denials(), "u.test."},
		{"NXDOMAIN below an unsigned delegation", "a.v.vent.test.", types.TypeA, z.denials(), "vent.test."},
		{"wildcard NODATA at an unsigned delegation", "u.w.test.", types.TypeMX, z.denials(), "u.w.test."},
	}
	for _, m := range containModes {
		for _, tc := range cases {
			r := scripted{a: z.auth, name: tc.qname, qtype: tc.qtype, records: tc.records, noDS: true}
			res := z.validate(t, r, m.mode, tc.qname, tc.qtype)
			if got, want := outcome(res), "insecure opt-out "+tc.at; got != want {
				t.Errorf("%s %s: %s, want %s", m.name, tc.what, got, want)
			}
			if res.Answer != nil || res.Wildcard != nil || len(res.Aliases) != 0 {
				t.Errorf("%s %s: an answer comes with the Insecure result", m.name, tc.what)
			}
		}
	}
}

// TestDenialProof_ExpandedNSECDeniesNothing: an NSEC relabelled from a
// wildcard's own name verifies like any wildcard expansion, but it says
// nothing about the name it was put at (RFC 4035 §5.3.4, §5.4). Used at
// or around www.w.test., which exists, it must not prove NODATA, NXDOMAIN
// or a wildcard answer.
func TestDenialProof_ExpandedNSECDeniesNothing(t *testing.T) {
	z := buildDenialZones(t, nil)
	nsec := func(as string) []*zone.ResourceRecord {
		rrset, sigs := z.relabelledN(t, "*.w.test.", types.TypeNSEC, as, 1)
		return joined(rrset, sigs)
	}
	wild, sigs := z.relabelledN(t, "*.w.test.", types.TypeA, "www.w.test.", 1)
	for _, tc := range []struct {
		what    string
		qtype   uint16
		records []*zone.ResourceRecord
	}{
		{"NODATA", types.TypeMX, nsec("www.w.test.")},
		{"NXDOMAIN", types.TypeA, nsec("v.w.test.")},
		{"wildcard answer", types.TypeA, joined(wild, sigs, nsec("v.w.test."))},
		{"wildcard answer and every denial", types.TypeA, joined(wild, sigs, nsec("v.w.test."), z.denials())},
	} {
		for _, m := range containModes {
			r := scripted{a: z.auth, name: "www.w.test.", qtype: tc.qtype, records: tc.records, noDS: true}
			if got := outcome(z.validate(t, r, m.mode, "www.w.test.", tc.qtype)); !isRejected(got) {
				t.Errorf("%s %s: %s", m.name, tc.what, got)
			}
		}
	}
}

// TestDenialProof_ExpandedNSEC3DeniesNothing: the same for an NSEC3. No
// signer makes one at a wildcard, so this one is signed by hand with the
// zone's key. It lists only MX at www.test., which has an A as well.
func TestDenialProof_ExpandedNSEC3DeniesNothing(t *testing.T) {
	z := buildDenialZones(t, &signer.NSEC3Options{})
	hash, err := dnssec.ComputeNSEC3Hash("www.test.", 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	next := base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(hash)
	_, key := seededKey(t, "test.", "test-ksk")
	made := record(t, "*.test.", types.TypeNSEC3, "1 0 0 - "+next+" MX RRSIG")
	sig := signedBy(t, key, "test.", made)
	at := strings.ToLower(next) + ".test."
	records := []*zone.ResourceRecord{relabel(made, at), relabel(sig, at)}
	for _, m := range containModes {
		// Without DS answers, which carry the zone's own NSEC3 at that hash.
		r := scripted{a: z.auth, name: "www.test.", qtype: types.TypeA, records: records, noDS: true}
		if got := outcome(z.validate(t, r, m.mode, "www.test.", types.TypeA)); !isRejected(got) {
			t.Errorf("%s: %s", m.name, got)
		}
	}
}

// TestDenialProof_NSEC3WithoutOptOutGoesFirst: a zone changing its NSEC3
// parameters has two chains, and only one may have the Opt-Out flag. The
// other proves that a name does not exist, whichever record comes first.
func TestDenialProof_NSEC3WithoutOptOutGoesFirst(t *testing.T) {
	plain := buildDenialZones(t, &signer.NSEC3Options{Salt: []byte{0xab}})
	optOut := buildDenialZones(t, &signer.NSEC3Options{OptOut: true})
	const tries = 8 // the order of a zone's records varies
	for _, m := range containModes {
		for i := range tries {
			records := joined(optOut.denials(), plain.denials())
			if i%2 == 1 {
				records = joined(plain.denials(), optOut.denials())
			}
			r := scripted{a: plain.auth, name: "nope.test.", qtype: types.TypeA, records: records}
			if got := outcome(plain.validate(t, r, m.mode, "nope.test.", types.TypeA)); got != isNXDomain {
				t.Errorf("%s: %s, want %s", m.name, got, isNXDomain)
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

// TestDenialProof_AliasIsNotFollowedForItself: a query for the CNAME at a
// name, or for a type that is next to one (RFC 4035 §2.5), is about that
// name. When the answer lacks the record, what the CNAME leads to says
// nothing about it.
func TestDenialProof_AliasIsNotFollowedForItself(t *testing.T) {
	for _, kind := range denialKinds {
		z := buildDenialZones(t, kind.nsec3)
		for _, m := range containModes {
			for _, qtype := range []uint16{types.TypeCNAME, types.TypeNSEC, types.TypeRRSIG} {
				honest := outcome(z.validate(t, z.auth, m.mode, "al.test.", qtype))
				for what, records := range map[string][]*zone.ResourceRecord{"nothing": nil, "denials": z.denials()} {
					r := scripted{a: z.auth, name: "al.test.", qtype: qtype, records: records}
					got := outcome(z.validate(t, r, m.mode, "al.test.", qtype))
					if got != honest && !isRejected(got) {
						t.Errorf("%s %s al.test. %s with %s: %s, want %s or a rejected outcome", kind.name, m.name,
							types.RRTypeName(qtype), what, got, honest)
					}
				}
			}
			for _, qtype := range []uint16{types.TypeA, types.TypeMX} {
				if res := z.validate(t, z.auth, m.mode, "al.test.", qtype); len(res.Aliases) != 1 {
					t.Errorf("%s %s al.test. %s: %d alias steps, want 1", kind.name, m.name, types.RRTypeName(qtype), len(res.Aliases))
				}
			}
		}
	}
}

// Types of the range RFC 6895 §3.1 sets aside for QTYPEs and Meta-TYPEs,
// which a type bitmap never lists (RFC 4034 §4.1.2), and the types on
// either side of it.
const (
	typeBelowMeta = 127
	typeFirstMeta = 128
	typeAXFR      = 252
	typeANY       = 255
	typeAboveMeta = 256
)

// TestDenialProof_QTypeNotInBitmaps: a record that shows which types are
// at a name does not show that a query for * has no data there (RFC 6840
// §4.2), be it alone or next to every RRset of the name, which is what a
// server that answers * gives. That a name has no records at all, or does
// not exist, is still proven.
func TestDenialProof_QTypeNotInBitmaps(t *testing.T) {
	for _, kind := range denialKinds {
		z := buildDenialZones(t, kind.nsec3)
		for _, m := range containModes {
			check := func(qname string, qtype uint16, records []*zone.ResourceRecord, isWanted func(string) bool) {
				r := scripted{a: z.auth, name: qname, qtype: qtype, records: records}
				if got := outcome(z.validate(t, r, m.mode, qname, qtype)); !isWanted(got) {
					t.Errorf("%s %s %s type %d, %d records: %s", kind.name, m.name, qname, qtype, len(records), got)
				}
			}
			is := func(want string) func(string) bool { return func(got string) bool { return got == want } }
			for _, qname := range []string{"www.test.", "*.w.test.", "test.", "www.child.test."} {
				var all []*zone.ResourceRecord
				for _, rr := range z.tld.AllRecords() {
					if rr.Label == qname {
						all = append(all, rr)
					}
				}
				for _, qtype := range []uint16{typeFirstMeta, typeAXFR, typeANY} {
					check(qname, qtype, z.denials(), isRejected)
					check(qname, qtype, joined(all, z.denials()), isRejected)
				}
			}
			check("www.test.", typeBelowMeta, z.denials(), is(isNoData))
			check("www.test.", typeAboveMeta, z.denials(), is(isNoData))
			check("ent.test.", typeANY, z.denials(), is(isNoData))
			check("*.we.test.", typeANY, z.denials(), is(isNoData))
			if kind.optOut {
				check("q.w.test.", typeANY, z.denials(), func(got string) bool {
					return isRejected(got) || got == "insecure opt-out q.w.test."
				})
				check("nope.test.", typeANY, z.denials(), is("insecure opt-out nope.test."))
				continue
			}
			check("q.w.test.", typeANY, z.denials(), isRejected)
			check("q.we.test.", typeANY, z.denials(), is(isNoData))
			check("nope.test.", typeANY, z.denials(), is(isNXDomain))
		}
	}
}
