package memory_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/resolver"
	"github.com/shigeya/dnsdata-go/resolver/memory"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

// A child zone's operator signs data at names outside the child with the
// child's own key, and sets the RRSIG Labels field so that the owner
// RFC 4035 §5.3.2 rebuilds is a wildcard above the child: the shape of
// "Mind the Gap" (arXiv 2512.11431). The verifier must not accept it
// (draft-zhang-dnssec-wildcard-validation-03 §4.1), and the honest
// answers around it must still validate.

const (
	containParent = "p.test."
	containChild  = "a.p.test."
	containSeed   = "contain-child-ksk"
	containTLSA   = "3 1 1 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
)

// containment is the hierarchy . → test. → p.test. → a.p.test., each
// zone signed with NSEC by one key.
type containment struct {
	auth    *memory.Authority
	rootKSK *signer.Key
	child   *signer.Key
}

func buildContainment(t *testing.T) containment {
	t.Helper()
	rootK := fixedKey(t, ".", "root-ksk", signer.FlagsKSK)
	tldK := fixedKey(t, "test.", "contain-test-ksk", signer.FlagsKSK)
	parentK := fixedKey(t, containParent, "contain-parent-ksk", signer.FlagsKSK)
	childK := fixedKey(t, containChild, containSeed, signer.FlagsKSK)
	root := readZone(t, `. 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS `+ds(t, tldK)+"\n")
	tld := readZone(t, `$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.53
* TXT "wildcard below the test. apex"
p NS ns.p.test.
p DS `+ds(t, parentK)+`
ns.p A 192.0.2.54
`)
	parent := readZone(t, `$ORIGIN p.test.
$TTL 3600
@ SOA ns.p.test. hostmaster.p.test. 1 7200 3600 1209600 300
@ NS ns.p.test.
ns A 192.0.2.54
real A 192.0.2.30
*.w A 192.0.2.20
*.w TXT "parent wildcard"
*.w TLSA `+containTLSA+`
a NS ns.a.p.test.
a DS `+ds(t, childK)+`
ns.a A 192.0.2.55
`)
	child := readZone(t, `$ORIGIN a.p.test.
$TTL 3600
@ SOA ns.a.p.test. hostmaster.a.p.test. 1 7200 3600 1209600 300
@ NS ns.a.p.test.
ns A 192.0.2.55
www A 192.0.2.40
x CNAME n.p.test.
`)
	a, err := memory.New(
		memory.WithZone(".", sign(t, root, ".", []*signer.Key{rootK}, inception, expiration)),
		memory.WithZone("test.", sign(t, tld, "test.", []*signer.Key{tldK}, inception, expiration)),
		memory.WithZone(containParent, sign(t, parent, containParent, []*signer.Key{parentK}, inception, expiration)),
		memory.WithZone(containChild, sign(t, child, containChild, []*signer.Key{childK}, inception, expiration)),
	)
	if err != nil {
		t.Fatal(err)
	}
	return containment{auth: a, rootKSK: rootK, child: childK}
}

// childSigningKey is the child's DNSKEY with its private key, to sign
// what the child's operator chooses.
func childSigningKey(t *testing.T, c containment) *dnssec.DNSKey {
	t.Helper()
	d := sha256.Sum256([]byte(containSeed))
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	rr, err := c.child.DNSKEYRecord(3600)
	if err != nil {
		t.Fatal(err)
	}
	k := rr.Handler().(*dnssec.DNSKey)
	k.SetPrivateKey(priv)
	return k
}

// forgedRRset is one record at owner and its RRSIG by the child's key,
// with the given Labels field; the signature is sound for the owner the
// Labels field rebuilds.
func forgedRRset(t *testing.T, c containment, owner string, qtype uint16, labels uint8) []*zone.ResourceRecord {
	t.Helper()
	values := map[uint16]string{
		types.TypeA:    "203.0.113.66",
		types.TypeTXT:  `"forged"`,
		types.TypeTLSA: "3 1 1 " + strings.Repeat("66", 32),
	}
	rr, err := zone.NewResourceRecord(owner, 3600, "IN", qtype, values[qtype])
	if err != nil {
		t.Fatal(err)
	}
	dz := dnssec.NewZone()
	dz.SetRegistry(zone.DefaultRegistry())
	dz.AddRR(rr)
	key := childSigningKey(t, c)
	sig := &dnssec.RRSig{
		TypeCovered: qtype, Algorithm: key.Algorithm, Labels: labels, OriginalTTL: 3600,
		Expire: expiration.Unix(), Inception: inception.Unix(), KeyTag: key.KeyTag, Signer: containChild,
	}
	digest, err := dz.CreateDigestTarget(sig, owner, qtype)
	if err != nil || digest == nil {
		t.Fatalf("digest: %v", err)
	}
	if sig.Signature, err = key.Sign(digest); err != nil {
		t.Fatal(err)
	}
	sigRR, err := zone.NewResourceRecord(owner, 3600, "IN", types.TypeRRSIG, sig.ValueString())
	if err != nil {
		t.Fatal(err)
	}
	return []*zone.ResourceRecord{rr, sigRR}
}

// injecting answers (qname, qtype) with the authority's own answer (the
// NXDOMAIN and its signed NSEC records) plus extra, with RCODE 0.
type injecting struct {
	a            *memory.Authority
	qname        string
	qtype        uint16
	extra        []*zone.ResourceRecord
	withChildKey bool
}

func (r injecting) Query(ctx context.Context, name string, qtype uint16) (resolver.Response, error) {
	resp, err := r.a.Query(ctx, name, qtype)
	if err != nil || !dnssec.EqualCanonicalNames(name, r.qname) || qtype != r.qtype {
		return resp, err
	}
	records := append(append([]*zone.ResourceRecord(nil), resp.Records...), r.extra...)
	if r.withChildKey {
		keys, _ := r.a.Query(ctx, containChild, types.TypeDNSKEY)
		records = append(records, keys.Records...)
	}
	return resolver.Response{Records: records}, nil
}

func containVerifier(t *testing.T, c containment, r verifier.Resolver, mode verifier.CutDiscovery, cache verifier.Cache) *verifier.Verifier {
	t.Helper()
	anchors, err := signer.RootAnchors(c.rootKSK)
	if err != nil {
		t.Fatal(err)
	}
	opts := []verifier.Option{
		verifier.WithResolver(r),
		verifier.WithTrustAnchors(anchors),
		verifier.WithClock(func() time.Time { return now }),
		verifier.WithZoneHandlers(),
		verifier.WithCutDiscovery(mode),
	}
	if cache != nil {
		opts = append(opts, verifier.WithCache(cache))
	}
	v, err := verifier.NewVerifier(opts...)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

var containModes = []struct {
	name string
	mode verifier.CutDiscovery
}{{"by-label", verifier.CutByLabel}, {"by-signer", verifier.CutBySigner}}

// TestSignerContainment_HonestAnswersValidate: wildcards (below an apex
// and deeper), apexes, the root, and names in both zones. An RRSIG over
// a wildcard owner itself and over a DS is covered in dnssec's
// containment table.
func TestSignerContainment_HonestAnswersValidate(t *testing.T) {
	c := buildContainment(t)
	cases := []struct {
		qname string
		qtype uint16
		want  verifier.Verdict
		wild  string
	}{
		{"www.a.p.test.", types.TypeA, verifier.VerdictSecure, ""},
		{"real.p.test.", types.TypeA, verifier.VerdictSecure, ""},
		{"q.w.p.test.", types.TypeA, verifier.VerdictSecure, "*.w.p.test."},
		{"q.w.p.test.", types.TypeTXT, verifier.VerdictSecure, "*.w.p.test."},
		{"_25._tcp.q.w.p.test.", types.TypeTLSA, verifier.VerdictSecure, "*.w.p.test."},
		{"q.test.", types.TypeTXT, verifier.VerdictSecure, "*.test."},
		{"p.test.", types.TypeSOA, verifier.VerdictSecure, ""},
		{"a.p.test.", types.TypeSOA, verifier.VerdictSecure, ""},
		{".", types.TypeSOA, verifier.VerdictSecure, ""},
		{".", types.TypeDNSKEY, verifier.VerdictSecure, ""},
		{"n.p.test.", types.TypeA, verifier.VerdictSecureNXDomain, ""},
		{"x.a.p.test.", types.TypeA, verifier.VerdictSecureNXDomain, ""},
	}
	for _, m := range containModes {
		v := containVerifier(t, c, c.auth, m.mode, nil)
		for _, tc := range cases {
			res := validate(t, v, tc.qname, tc.qtype)
			if res.Verdict != tc.want {
				t.Errorf("%s %s %s: verdict %s (%s %s), want %s", m.name, tc.qname, types.RRTypeName(tc.qtype),
					res.Verdict, res.ReasonCode, res.BogusReason, tc.want)
				continue
			}
			gotWild := ""
			if res.Wildcard != nil {
				gotWild = res.Wildcard.Source
			}
			if gotWild != tc.wild {
				t.Errorf("%s %s %s: wildcard %q, want %q", m.name, tc.qname, types.RRTypeName(tc.qtype), gotWild, tc.wild)
			}
		}
	}
}

// TestSignerContainment_ChildSignedParentNameIsBogus: the child's key
// over a name in the parent, rebuilt as *.p.test., next to the parent's
// real NSEC; with the child's DNSKEY RRset added to the answer, with a
// cache that already holds the child's keys, and reached through a
// CNAME in the child.
func TestSignerContainment_ChildSignedParentNameIsBogus(t *testing.T) {
	c := buildContainment(t)
	// code: only the zone's own RRSIGs are checked, so a name the parent
	// does not hold has no RRSIG at all; real.p.test. keeps the parent's,
	// which no longer covers the RRset the forged record joined.
	attacks := []struct {
		qname string
		qtype uint16
		code  string
	}{
		{"n.p.test.", types.TypeA, verifier.CodeNoRRSIG},
		{"n.p.test.", types.TypeTXT, verifier.CodeNoRRSIG},
		{"_25._tcp.n.p.test.", types.TypeTLSA, verifier.CodeNoRRSIG},
		{"real.p.test.", types.TypeA, verifier.CodeSigInvalid},
	}
	for _, m := range containModes {
		for _, a := range attacks {
			forged := forgedRRset(t, c, a.qname, a.qtype, 2)
			name := m.name + " " + a.qname + " " + types.RRTypeName(a.qtype)
			plain := injecting{a: c.auth, qname: a.qname, qtype: a.qtype, extra: forged}
			withKey := plain
			withKey.withChildKey = true
			cache := verifier.NewMemoryCache()
			warm := containVerifier(t, c, c.auth, m.mode, cache)
			if res := validate(t, warm, "www.a.p.test.", types.TypeA); res.Verdict != verifier.VerdictSecure {
				t.Fatalf("warming the cache: %s", res.Verdict)
			}
			for label, v := range map[string]*verifier.Verifier{
				"answer":           containVerifier(t, c, plain, m.mode, nil),
				"answer+childkeys": containVerifier(t, c, withKey, m.mode, nil),
				"answer+cache":     containVerifier(t, c, plain, m.mode, cache),
			} {
				res := validate(t, v, a.qname, a.qtype)
				if res.Verdict != verifier.VerdictBogus || res.ReasonCode != a.code {
					t.Errorf("%s (%s): verdict %s %s, want bogus %s", name, label, res.Verdict, res.ReasonCode, a.code)
				}
				for _, step := range res.Chain {
					for _, s := range step.Signatures {
						if dnssec.EqualCanonicalNames(s.Signer, containChild) && dnssec.EqualCanonicalNames(s.Name, a.qname) {
							t.Errorf("%s (%s): the child's RRSIG was checked in %s (%s)", name, label, step.Zone, s.Result)
						}
					}
				}
			}
		}
		forged := forgedRRset(t, c, "n.p.test.", types.TypeA, 2)
		v := containVerifier(t, c, injecting{a: c.auth, qname: "n.p.test.", qtype: types.TypeA, extra: forged}, m.mode, nil)
		if res := validate(t, v, "x.a.p.test.", types.TypeA); res.Verdict != verifier.VerdictBogus {
			t.Errorf("%s via CNAME x.a.p.test.: verdict %s, want bogus", m.name, res.Verdict)
		}
	}
}

// TestSignerContainment_WildcardAboveOwnZoneIsBogus: the child's key over
// a name in the child itself, with Labels 1, so the rebuilt owner is
// *.test., which lies above the child (and exists in test.).
func TestSignerContainment_WildcardAboveOwnZoneIsBogus(t *testing.T) {
	c := buildContainment(t)
	for _, m := range containModes {
		for _, qtype := range []uint16{types.TypeA, types.TypeTXT} {
			forged := forgedRRset(t, c, "n.a.p.test.", qtype, 1)
			v := containVerifier(t, c, injecting{a: c.auth, qname: "n.a.p.test.", qtype: qtype, extra: forged}, m.mode, nil)
			res := validate(t, v, "n.a.p.test.", qtype)
			if res.Verdict != verifier.VerdictBogus {
				src := ""
				if res.Wildcard != nil {
					src = res.Wildcard.Source
				}
				t.Errorf("%s n.a.p.test. %s: verdict %s (wildcard %q), want bogus", m.name, types.RRTypeName(qtype), res.Verdict, src)
			}
		}
	}
}
