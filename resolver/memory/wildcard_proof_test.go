package memory_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/resolver"
	"github.com/shigeya/dnsdata-go/resolver/memory"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

// A wildcard RRset answers a name only when the next closer name does not
// exist (RFC 4035 §5.3.4, RFC 5155 §8.8). The tests here present the
// zone's own wildcard RRset, relabelled, at names it must not answer,
// together with every denial record of the zone, and check that the
// answers a wildcard may give still validate.

const wildcardProofZone = `$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.1
* A 192.0.2.99
same A 192.0.2.99
sub A 192.0.2.2
x.ent A 192.0.2.3
*.wc CNAME ns.test.
sub.wc A 192.0.2.4
x.ent.wc A 192.0.2.5
*.wd DNAME same.test.
sub.wd A 192.0.2.6
x.ent.wd A 192.0.2.7
`

// wildcardProof is the root and test., signed with two ZSKs so that every
// RRset has two valid RRSIGs.
type wildcardProof struct {
	auth    *memory.Authority
	tld     *zone.Zone
	rootKSK *signer.Key
}

func buildWildcardProof(t *testing.T, nsec3 *signer.NSEC3Options) wildcardProof {
	t.Helper()
	opts := signer.Options{Inception: inception, Expiration: expiration, NSEC3: nsec3}
	rootK := fixedKey(t, ".", "root-ksk", signer.FlagsKSK)
	tldKeys := []*signer.Key{
		fixedKey(t, "test.", "test-ksk", signer.FlagsKSK),
		fixedKey(t, "test.", "wildcard-zsk-1", signer.FlagsZSK),
		fixedKey(t, "test.", "wildcard-zsk-2", signer.FlagsZSK),
	}
	root := readZone(t, `. 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS `+ds(t, tldKeys[0])+"\n")
	tld := signWith(t, readZone(t, wildcardProofZone), "test.", tldKeys, opts)
	a, err := memory.New(
		memory.WithZone(".", signWith(t, root, ".", []*signer.Key{rootK}, opts)),
		memory.WithZone("test.", tld),
	)
	if err != nil {
		t.Fatal(err)
	}
	return wildcardProof{auth: a, tld: tld, rootKSK: rootK}
}

// relabelled returns the zone's rrtype RRset at owner and its RRSIGs with
// their owner name replaced by as.
func (w wildcardProof) relabelled(t *testing.T, owner string, rrtype uint16, as string) (rrset, sigs []*zone.ResourceRecord) {
	t.Helper()
	return w.relabelledN(t, owner, rrtype, as, 2)
}

// relabelledN is relabelled for a zone whose RRsets have wantSigs RRSIGs.
func (w wildcardProof) relabelledN(t *testing.T, owner string, rrtype uint16, as string, wantSigs int) (rrset, sigs []*zone.ResourceRecord) {
	t.Helper()
	for _, rr := range w.tld.AllRecords() {
		if !strings.EqualFold(rr.Label, owner) {
			continue
		}
		c := &zone.ResourceRecord{Label: as, TTL: rr.TTL, Class: rr.Class, Type: rr.Type, Value: rr.Value}
		switch {
		case rr.Type == rrtype:
			rrset = append(rrset, c)
		case rr.Type == types.TypeRRSIG && strings.HasPrefix(rr.Value, types.RRTypeName(rrtype)+" "):
			sigs = append(sigs, c)
		}
	}
	if len(rrset) == 0 || len(sigs) != wantSigs {
		t.Fatalf("%s %s: %d records, %d RRSIGs, want some and %d", owner, types.RRTypeName(rrtype), len(rrset), len(sigs), wantSigs)
	}
	return rrset, sigs
}

// denials returns every NSEC / NSEC3 of the zone with its RRSIGs.
func (w wildcardProof) denials() []*zone.ResourceRecord {
	var out []*zone.ResourceRecord
	for _, rr := range w.tld.AllRecords() {
		isSig := rr.Type == types.TypeRRSIG && strings.HasPrefix(rr.Value, "NSEC")
		if isSig || rr.Type == types.TypeNSEC || rr.Type == types.TypeNSEC3 {
			out = append(out, rr)
		}
	}
	return out
}

// Index of the fields of an RRSIG's presentation form.
const (
	sigFieldLabels = 2
	sigFieldKeyTag = 6
	sigFieldSigner = 7
)

// brokenSig is sig with fields replaced, so that it no longer verifies.
func brokenSig(sig *zone.ResourceRecord, fields map[int]string) *zone.ResourceRecord {
	f := strings.Fields(sig.Value)
	for i, v := range fields {
		f[i] = v
	}
	return &zone.ResourceRecord{Label: sig.Label, TTL: sig.TTL, Class: sig.Class, Type: sig.Type, Value: strings.Join(f, " ")}
}

// scripted answers one (name, qtype) with records and, with noDS, every
// DS query below test. with dsRecords; the authority answers the rest.
type scripted struct {
	a         *memory.Authority
	name      string
	qtype     uint16
	records   []*zone.ResourceRecord
	noDS      bool
	dsRecords []*zone.ResourceRecord
}

func (s scripted) Query(ctx context.Context, name string, qtype uint16) (resolver.Response, error) {
	if name == s.name && qtype == s.qtype {
		return resolver.Response{Records: s.records}, nil
	}
	if s.noDS && qtype == types.TypeDS && name != "test." {
		return resolver.Response{Records: s.dsRecords}, nil
	}
	return s.a.Query(ctx, name, qtype)
}

func (w wildcardProof) validate(t *testing.T, r verifier.Resolver, mode verifier.CutDiscovery, qname string, qtype uint16) *verifier.Result {
	t.Helper()
	return validate(t, w.verifier(t, r, mode), qname, qtype)
}

// verifier is one for r, with opts besides those of the hierarchy.
func (w wildcardProof) verifier(t *testing.T, r verifier.Resolver, mode verifier.CutDiscovery, opts ...verifier.Option) *verifier.Verifier {
	t.Helper()
	anchors, err := signer.RootAnchors(w.rootKSK)
	if err != nil {
		t.Fatal(err)
	}
	v, err := verifier.NewVerifier(append([]verifier.Option{
		verifier.WithResolver(r),
		verifier.WithTrustAnchors(anchors),
		verifier.WithClock(func() time.Time { return now }),
		verifier.WithZoneHandlers(),
		verifier.WithCutDiscovery(mode),
	}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func joined(sets ...[]*zone.ResourceRecord) []*zone.ResourceRecord {
	var out []*zone.ResourceRecord
	for _, s := range sets {
		out = append(out, s...)
	}
	return out
}

var denialKinds = []struct {
	name   string
	nsec3  *signer.NSEC3Options
	optOut bool
}{
	{"nsec", nil, false},
	{"nsec3", &signer.NSEC3Options{}, false},
	{"nsec3-opt-out", &signer.NSEC3Options{OptOut: true}, true},
}

// TestWildcardProof_ReplayIsNotSecure: a wildcard RRset at a name whose
// next closer name exists, as a record of its own (sub) or as an empty
// non-terminal (ent), directly and through a CNAME and a DNAME hop, alone
// and with an RRSIG that does not verify before or after the valid ones.
func TestWildcardProof_ReplayIsNotSecure(t *testing.T) {
	cases := []struct {
		qname, wildcard, owner string
		rrtype                 uint16
	}{
		{"x.sub.test.", "*.test.", "x.sub.test.", types.TypeA},
		{"x.ent.test.", "*.test.", "x.ent.test.", types.TypeA},
		{"ent.test.", "*.test.", "ent.test.", types.TypeA},
		{"y.sub.wc.test.", "*.wc.test.", "y.sub.wc.test.", types.TypeCNAME},
		{"x.ent.wc.test.", "*.wc.test.", "x.ent.wc.test.", types.TypeCNAME},
		{"q.y.sub.wd.test.", "*.wd.test.", "y.sub.wd.test.", types.TypeDNAME},
		{"x.ent.wd.test.", "*.wd.test.", "ent.wd.test.", types.TypeDNAME},
	}
	for _, kind := range denialKinds {
		w := buildWildcardProof(t, kind.nsec3)
		for _, tc := range cases {
			rrset, sigs := w.relabelled(t, tc.wildcard, tc.rrtype, tc.owner)
			// One label more than the wildcard's own Labels field: the
			// next closer name taken from it is one label too long.
			longer := map[string]string{"*.test.": "2", "*.wc.test.": "3", "*.wd.test.": "3"}[tc.wildcard]
			answers := map[string][]*zone.ResourceRecord{"alone": joined(rrset, sigs)}
			for what, fields := range map[string]map[int]string{
				"labels":       {sigFieldLabels: longer},
				"other key":    {sigFieldLabels: longer, sigFieldKeyTag: "1"},
				"other signer": {sigFieldLabels: longer, sigFieldSigner: "other.test."},
			} {
				broken := []*zone.ResourceRecord{brokenSig(sigs[0], fields)}
				answers["broken first, "+what] = joined(rrset, broken, sigs)
				answers["broken last, "+what] = joined(rrset, sigs, broken)
			}
			for what, records := range answers {
				for _, m := range containModes {
					r := scripted{a: w.auth, name: tc.qname, qtype: types.TypeA, records: joined(records, w.denials()), noDS: true}
					res := w.validate(t, r, m.mode, tc.qname, types.TypeA)
					name := kind.name + " " + m.name + " " + tc.qname + " " + types.RRTypeName(tc.rrtype) + " " + what
					if kind.optOut {
						// An Opt-Out span makes some of these Insecure.
						if res.Verdict == verifier.VerdictSecure {
							t.Errorf("%s: verdict secure", name)
						}
						continue
					}
					if res.Verdict != verifier.VerdictBogus || res.ReasonCode != verifier.CodeWildcardProofMissing {
						t.Errorf("%s: verdict %s %s, want bogus %s", name, res.Verdict, res.ReasonCode, verifier.CodeWildcardProofMissing)
					}
				}
			}
		}
	}
}

// TestWildcardProof_HonestAnswersValidate: what a wildcard may answer,
// and the denials next to it, as the authority gives them. Under Opt-Out
// a name that does not exist is Insecure (RFC 5155 §9.2).
func TestWildcardProof_HonestAnswersValidate(t *testing.T) {
	cases := []struct {
		qname  string
		qtype  uint16
		want   verifier.Verdict
		source string
		exists bool
	}{
		{"y.test.", types.TypeA, verifier.VerdictSecure, "*.test.", false},
		{"a.b.test.", types.TypeA, verifier.VerdictSecure, "*.test.", false},
		{"x.ent.test.", types.TypeA, verifier.VerdictSecure, "", true},
		{"sub.test.", types.TypeA, verifier.VerdictSecure, "", true},
		{"y.test.", types.TypeMX, verifier.VerdictSecureNoData, "", false},
		{"a.b.test.", types.TypeMX, verifier.VerdictSecureNoData, "", false},
		{"ent.test.", types.TypeA, verifier.VerdictSecureNoData, "", true},
		{"x.sub.test.", types.TypeA, verifier.VerdictSecureNXDomain, "", false},
	}
	for _, kind := range denialKinds {
		w := buildWildcardProof(t, kind.nsec3)
		for _, m := range containModes {
			for _, tc := range cases {
				want, source := tc.want, tc.source
				if kind.optOut && !tc.exists {
					want, source = verifier.VerdictInsecure, ""
				}
				res := w.validate(t, w.auth, m.mode, tc.qname, tc.qtype)
				name := kind.name + " " + m.name + " " + tc.qname + " " + types.RRTypeName(tc.qtype)
				checkWildcard(t, name, res, want, source, res.Wildcard)
			}
		}
	}
}

// TestWildcardProof_AliasHops: a wildcard CNAME and DNAME whose next
// closer name is absent, with a broken RRSIG on either side.
func TestWildcardProof_AliasHops(t *testing.T) {
	cases := []struct {
		qname, wildcard, owner string
		rrtype                 uint16
	}{
		{"a.b.wc.test.", "*.wc.test.", "a.b.wc.test.", types.TypeCNAME},
		{"q.a.b.wd.test.", "*.wd.test.", "a.b.wd.test.", types.TypeDNAME},
	}
	for _, kind := range denialKinds[:2] {
		w := buildWildcardProof(t, kind.nsec3)
		for _, tc := range cases {
			rrset, sigs := w.relabelled(t, tc.wildcard, tc.rrtype, tc.owner)
			broken := []*zone.ResourceRecord{brokenSig(sigs[0], map[int]string{sigFieldLabels: "3"})}
			for what, records := range map[string][]*zone.ResourceRecord{
				"alone":        joined(rrset, sigs),
				"broken first": joined(rrset, broken, sigs),
				"broken last":  joined(rrset, sigs, broken),
			} {
				for _, m := range containModes {
					r := scripted{a: w.auth, name: tc.qname, qtype: types.TypeA, records: joined(records, w.denials())}
					res := w.validate(t, r, m.mode, tc.qname, types.TypeA)
					name := kind.name + " " + m.name + " " + tc.qname + " " + what
					if len(res.Aliases) != 1 {
						t.Errorf("%s: %d alias hops, verdict %s %s", name, len(res.Aliases), res.Verdict, res.ReasonCode)
						continue
					}
					checkWildcard(t, name, &verifier.Result{Verdict: res.Aliases[0].Verdict}, verifier.VerdictSecure, tc.wildcard, res.Aliases[0].Wildcard)
				}
			}
		}
	}
}

// TestWildcardProof_OnlyVerifiedLabelsCount: next to valid RRSIGs, one
// that does not verify changes neither the verdict nor the wildcard
// reported; and an RRset signed at its own name is not a synthesised one,
// even next to a valid RRSIG of a wildcard with the same data.
func TestWildcardProof_OnlyVerifiedLabelsCount(t *testing.T) {
	for _, kind := range denialKinds[:2] {
		w := buildWildcardProof(t, kind.nsec3)
		rrset, sigs := w.relabelled(t, "*.test.", types.TypeA, "a.b.test.")
		own, ownSigs := w.relabelled(t, "same.test.", types.TypeA, "same.test.")
		_, wildSigs := w.relabelled(t, "*.test.", types.TypeA, "same.test.")
		type answer struct {
			what, qname, source string
			records             []*zone.ResourceRecord
		}
		answers := []answer{
			{"one valid RRSIG", "a.b.test.", "*.test.", joined(rrset, sigs[:1])},
			{"own RRSIG first", "same.test.", "", joined(own, ownSigs, wildSigs)},
			{"own RRSIG last", "same.test.", "", joined(own, wildSigs, ownSigs)},
		}
		for _, labels := range []string{"0", "2", "3"} {
			broken := []*zone.ResourceRecord{brokenSig(sigs[0], map[int]string{sigFieldLabels: labels})}
			answers = append(answers,
				answer{"broken first, Labels " + labels, "a.b.test.", "*.test.", joined(rrset, broken, sigs)},
				answer{"broken last, Labels " + labels, "a.b.test.", "*.test.", joined(rrset, sigs, broken)})
		}
		for _, a := range answers {
			for _, m := range containModes {
				r := scripted{a: w.auth, name: a.qname, qtype: types.TypeA, records: joined(a.records, w.denials())}
				res := w.validate(t, r, m.mode, a.qname, types.TypeA)
				checkWildcard(t, kind.name+" "+m.name+" "+a.what, res, verifier.VerdictSecure, a.source, res.Wildcard)
			}
		}
	}
}

// TestWildcardProof_WildcardOwner: a name whose left-most label is an
// asterisk. The Labels field does not count that label (RFC 4034 §3.1.3),
// so the wildcard's own RRset is not a synthesised one; below another
// name, the wildcard still needs its proof.
func TestWildcardProof_WildcardOwner(t *testing.T) {
	for _, kind := range denialKinds {
		w := buildWildcardProof(t, kind.nsec3)
		for _, m := range containModes {
			res := w.validate(t, w.auth, m.mode, "*.test.", types.TypeA)
			checkWildcard(t, kind.name+" "+m.name+" *.test. A", res, verifier.VerdictSecure, "", res.Wildcard)
			res = w.validate(t, w.auth, m.mode, "*.wc.test.", types.TypeCNAME)
			checkWildcard(t, kind.name+" "+m.name+" *.wc.test. CNAME", res, verifier.VerdictSecure, "", res.Wildcard)
			if kind.optOut {
				continue
			}
			res = w.validate(t, w.auth, m.mode, "*.b.test.", types.TypeA)
			checkWildcard(t, kind.name+" "+m.name+" *.b.test. A", res, verifier.VerdictSecure, "*.test.", res.Wildcard)
			for _, owner := range []string{"*.sub.test.", "*.ent.test."} {
				rrset, sigs := w.relabelled(t, "*.test.", types.TypeA, owner)
				r := scripted{a: w.auth, name: owner, qtype: types.TypeA, records: joined(rrset, sigs, w.denials()), noDS: true}
				res = w.validate(t, r, m.mode, owner, types.TypeA)
				checkWildcard(t, kind.name+" "+m.name+" "+owner+" A", res, verifier.VerdictBogus, "", res.Wildcard)
			}
		}
	}
}

// TestWildcardProof_BelowTheRoot: a wildcard just below the root of a
// private hierarchy, whose owner is "*.".
func TestWildcardProof_BelowTheRoot(t *testing.T) {
	rootK := fixedKey(t, ".", "root-ksk", signer.FlagsKSK)
	for _, kind := range denialKinds[:2] {
		root := signWith(t, readZone(t, `. 86400 SOA ns.host. hostmaster.host. 1 1800 900 604800 86400
. 86400 NS ns.host.
ns.host. 86400 A 192.0.2.1
*. 86400 A 192.0.2.99
`), ".", []*signer.Key{rootK}, signer.Options{Inception: inception, Expiration: expiration, NSEC3: kind.nsec3})
		a, err := memory.New(memory.WithZone(".", root))
		if err != nil {
			t.Fatal(err)
		}
		w := wildcardProof{auth: a, tld: root, rootKSK: rootK}
		for _, m := range containModes {
			for qname, source := range map[string]string{"foo.": "*.", "a.foo.": "*.", "*.": "", "ns.host.": ""} {
				res := w.validate(t, a, m.mode, qname, types.TypeA)
				checkWildcard(t, kind.name+" "+m.name+" "+qname, res, verifier.VerdictSecure, source, res.Wildcard)
			}
		}
	}
}

// checkWildcard compares a verdict and the wildcard source reported with
// it ("" for none).
func checkWildcard(t *testing.T, name string, res *verifier.Result, want verifier.Verdict, source string, wc *verifier.WildcardInfo) {
	t.Helper()
	if res.Verdict != want {
		t.Errorf("%s: verdict %s (%s %s), want %s", name, res.Verdict, res.ReasonCode, res.BogusReason, want)
		return
	}
	got := ""
	if wc != nil {
		got = wc.Source
	}
	if got != source {
		t.Errorf("%s: wildcard %q, want %q", name, got, source)
	}
}
