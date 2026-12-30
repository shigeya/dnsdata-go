package memory_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/resolver"
	"github.com/shigeya/dnsdata-go/resolver/memory"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/wire"
	"github.com/shigeya/dnsdata-go/zone"
)

// What the verifier uses must be what it verified: the keys of the DNSKEY
// RRset that chained to the DS, the records of the RRset whose signature
// was checked. These tests add records under other spellings of a name,
// and answers that change between two queries, and allow only the outcome
// of the authority's own answers or a rejected one.

const (
	identityZone  = "ks.test."
	identityChild = "a.ks.test."
	outsiderSeed  = "identity-outsider"
)

// buildIdentityZones is the hierarchy . → test. → ks.test. → a.ks.test.,
// each zone signed by one key.
func buildIdentityZones(t *testing.T, nsec3 *signer.NSEC3Options) wildcardProof {
	t.Helper()
	opts := signer.Options{Inception: inception, Expiration: expiration, NSEC3: nsec3}
	rootK := fixedKey(t, ".", "root-ksk", signer.FlagsKSK)
	tldK := fixedKey(t, "test.", "identity-test-ksk", signer.FlagsKSK)
	zoneK := fixedKey(t, identityZone, "identity-zone-ksk", signer.FlagsKSK)
	childK := fixedKey(t, identityChild, "identity-child-ksk", signer.FlagsKSK)
	root := readZone(t, `. 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS `+ds(t, tldK)+"\n")
	tld := readZone(t, `$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.53
ks NS ns.ks.test.
ks DS `+ds(t, zoneK)+`
ns.ks A 192.0.2.54
`)
	mid := readZone(t, `$ORIGIN ks.test.
$TTL 3600
@ SOA ns.ks.test. hostmaster.ks.test. 1 7200 3600 1209600 300
@ NS ns.ks.test.
ns A 192.0.2.54
real A 192.0.2.30
alias CNAME real.ks.test.
d DNAME a.ks.test.
a NS ns.a.ks.test.
a DS `+ds(t, childK)+`
ns.a A 192.0.2.55
`)
	child := readZone(t, `$ORIGIN a.ks.test.
$TTL 3600
@ SOA ns.a.ks.test. hostmaster.a.ks.test. 1 7200 3600 1209600 300
@ NS ns.a.ks.test.
ns A 192.0.2.55
www A 192.0.2.40
`)
	a, err := memory.New(
		memory.WithZone(".", signWith(t, root, ".", []*signer.Key{rootK}, opts)),
		memory.WithZone("test.", signWith(t, tld, "test.", []*signer.Key{tldK}, opts)),
		memory.WithZone(identityZone, signWith(t, mid, identityZone, []*signer.Key{zoneK}, opts)),
		memory.WithZone(identityChild, signWith(t, child, identityChild, []*signer.Key{childK}, opts)),
	)
	if err != nil {
		t.Fatal(err)
	}
	return wildcardProof{auth: a, rootKSK: rootK}
}

// spellings are other ways to write the first label's letters, the final
// dot or an octet of name, and names that only a Unicode case mapping
// takes for it.
func spellings(name string) map[string]string {
	return map[string]string{
		"same":              name,
		"upper case":        strings.ToUpper(name),
		"one capital":       strings.ToUpper(name[:1]) + name[1:],
		"no final dot":      strings.TrimSuffix(name, "."),
		"decimal escape":    strings.Replace(name, "s", `\115`, 1),
		"capital escape":    strings.Replace(name, "s", `\083`, 1),
		"letter escape":     strings.Replace(name, "s", `\s`, 1),
		"empty label":       strings.TrimSuffix(name, ".") + "..",
		"Kelvin sign":       strings.Replace(name, "k", "\u212a", 1),
		"long s":            strings.Replace(name, "s", "\u017f", 1),
		"surrounding space": " " + name,
	}
}

// outsider is a key of no zone, as a DNSKEY record owned by owner.
func outsider(t *testing.T, owner string) (*zone.ResourceRecord, *dnssec.DNSKey) {
	t.Helper()
	return seededKey(t, owner, outsiderSeed)
}

// seededKey is the key of [fixedKey] as a DNSKEY record owned by owner,
// and as a key to sign with.
func seededKey(t *testing.T, owner, seed string) (*zone.ResourceRecord, *dnssec.DNSKey) {
	t.Helper()
	rr, err := fixedKey(t, identityZone, seed, signer.FlagsKSK).DNSKEYRecord(3600)
	if err != nil {
		t.Fatal(err)
	}
	rr = relabel(rr, owner)
	d := sha256.Sum256([]byte(seed))
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	k := rr.Handler().(*dnssec.DNSKey)
	k.SetPrivateKey(priv)
	return rr, k
}

func relabel(rr *zone.ResourceRecord, owner string) *zone.ResourceRecord {
	return &zone.ResourceRecord{Label: owner, TTL: rr.TTL, Class: rr.Class, Type: rr.Type, Value: rr.Value}
}

// signedBy is an RRSIG over rrset by key, naming signerName.
func signedBy(t *testing.T, key *dnssec.DNSKey, signerName string, rrset ...*zone.ResourceRecord) *zone.ResourceRecord {
	t.Helper()
	owner, rrtype := rrset[0].Label, rrset[0].Type
	dz := dnssec.NewZone()
	for _, rr := range rrset {
		dz.AddRR(relabel(rr, owner))
	}
	sig := &dnssec.RRSig{
		TypeCovered: rrtype, Algorithm: key.Algorithm, Labels: uint8(dnssec.LabelCount(strings.TrimPrefix(owner, "*."))), OriginalTTL: 3600,
		Expire: expiration.Unix(), Inception: inception.Unix(), KeyTag: key.KeyTag, Signer: signerName,
	}
	digest, err := dz.CreateDigestTarget(sig, owner, rrtype)
	if err != nil || digest == nil {
		t.Fatalf("digest: %v", err)
	}
	if sig.Signature, err = key.Sign(digest); err != nil {
		t.Fatal(err)
	}
	return record(t, owner, types.TypeRRSIG, sig.ValueString())
}

func record(t *testing.T, owner string, rrtype uint16, value string) *zone.ResourceRecord {
	t.Helper()
	rr, err := zone.NewResourceRecord(owner, 3600, "IN", rrtype, value)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

// question is one (name, type) asked of a resolver.
type question struct {
	name  string
	qtype uint16
}

// edited passes the authority's answers through edit, which gets the
// records and how many times the question was asked before.
type edited struct {
	a     *memory.Authority
	edit  edits
	asked map[question]int
}

type edits = map[question]func(records []*zone.ResourceRecord, asked int) []*zone.ResourceRecord

func (r edited) Query(ctx context.Context, name string, qtype uint16) (resolver.Response, error) {
	resp, err := r.a.Query(ctx, name, qtype)
	q := question{name, qtype}
	if f := r.edit[q]; f != nil && err == nil {
		resp.RCode = 0
		resp.Records = f(append([]*zone.ResourceRecord(nil), resp.Records...), r.asked[q])
	}
	r.asked[q]++
	return resp, err
}

// adding returns an edit that appends extra.
func adding(extra ...*zone.ResourceRecord) func([]*zone.ResourceRecord, int) []*zone.ResourceRecord {
	return func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord { return append(records, extra...) }
}

// canSign reports whether an RRSIG can name signer: it has a wire form, and
// no white space in front.
func canSign(signer string) bool {
	_, err := wire.DomainNameToWire(signer)
	return err == nil && !strings.HasPrefix(signer, " ")
}

// replacing returns an edit that answers with records only.
func replacing(records ...*zone.ResourceRecord) func([]*zone.ResourceRecord, int) []*zone.ResourceRecord {
	return func([]*zone.ResourceRecord, int) []*zone.ResourceRecord { return records }
}

// ofType returns the records of type rrtype.
func ofType(records []*zone.ResourceRecord, rrtype uint16) []*zone.ResourceRecord {
	var out []*zone.ResourceRecord
	for _, rr := range records {
		if rr.Type == rrtype {
			out = append(out, rr)
		}
	}
	return out
}

// checkHonestOrRejected runs qname / qtype against the rewritten answers
// and fails unless the outcome is the authority's own or a rejected one.
func checkHonestOrRejected(t *testing.T, w wildcardProof, what string, e edits, qname string, qtype uint16) {
	t.Helper()
	for _, m := range containModes {
		want := withValues(w.validate(t, w.auth, m.mode, qname, qtype))
		got := withValues(w.validate(t, edited{w.auth, e, map[question]int{}}, m.mode, qname, qtype))
		if got != want && !isRejected(got) {
			t.Errorf("%s, %s: %s %s = %q, want %q or a rejected outcome", what, m.name, qname, types.RRTypeName(qtype), got, want)
		}
	}
}

// TestKeyIdentity_AddedKeyIsNotUsed: a DNSKEY added to a zone's DNSKEY
// answer, under any spelling of the zone's name, is not a key of the zone.
func TestKeyIdentity_AddedKeyIsNotUsed(t *testing.T) {
	w := buildIdentityZones(t, nil)
	for spelling, owner := range spellings(identityZone) {
		keyRR, key := outsider(t, owner)
		for _, signerName := range []string{owner, identityZone} {
			if !canSign(signerName) || !canSign(owner) {
				continue
			}
			answer := func(rr *zone.ResourceRecord) func([]*zone.ResourceRecord, int) []*zone.ResourceRecord {
				return replacing(rr, signedBy(t, key, signerName, rr))
			}
			for _, tc := range []struct {
				what    string
				qname   string
				replace question
				rr      *zone.ResourceRecord
			}{
				{"A", "real.ks.test.", question{"real.ks.test.", types.TypeA},
					record(t, "real.ks.test.", types.TypeA, "203.0.113.66")},
				{"CNAME", "alias.ks.test.", question{"alias.ks.test.", types.TypeA},
					record(t, "alias.ks.test.", types.TypeCNAME, "www.a.ks.test.")},
				{"DNAME", "real.d.ks.test.", question{"real.d.ks.test.", types.TypeA},
					record(t, "d.ks.test.", types.TypeDNAME, "ks.test.")},
				{"NXDOMAIN", "real.ks.test.", question{"real.ks.test.", types.TypeA},
					record(t, identityZone, types.TypeNSEC, "zz.ks.test. NS SOA RRSIG NSEC DNSKEY")},
				{"no DS", "www.a.ks.test.", question{identityChild, types.TypeDS},
					record(t, identityChild, types.TypeNSEC, "zz.ks.test. NS RRSIG NSEC")},
			} {
				checkHonestOrRejected(t, w, tc.what+", "+spelling+", signer "+signerName, edits{
					{identityZone, types.TypeDNSKEY}: adding(keyRR),
					tc.replace:                       answer(tc.rr),
				}, tc.qname, types.TypeA)
			}
		}
	}
}

// TestKeyIdentity_AddedDSIsNotUsed: a DS for the added key, itself added
// to the parent's DS answer, does not authenticate it, neither for data
// nor as the signer of the zone's DNSKEY RRset.
func TestKeyIdentity_AddedDSIsNotUsed(t *testing.T) {
	w := buildIdentityZones(t, nil)
	digest := ds(t, fixedKey(t, identityZone, outsiderSeed, signer.FlagsKSK))
	for spelling, owner := range spellings(identityZone) {
		if !canSign(owner) {
			continue
		}
		variantKey, key := outsider(t, owner)
		plainKey, _ := outsider(t, identityZone)
		// The RRset at the zone's name, with the added key in it, signed
		// by the added key under the other spelling.
		addKeys := func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
			rrset := append(ofType(records, types.TypeDNSKEY), plainKey)
			return append(records, plainKey, variantKey, signedBy(t, key, owner, rrset...))
		}
		a := record(t, "real.ks.test.", types.TypeA, "203.0.113.66")
		checkHonestOrRejected(t, w, spelling, edits{
			{identityZone, types.TypeDS}:     adding(record(t, owner, types.TypeDS, digest)),
			{identityZone, types.TypeDNSKEY}: addKeys,
			{"real.ks.test.", types.TypeA}:   replacing(a, signedBy(t, key, identityZone, a)),
		}, "real.ks.test.", types.TypeA)
	}
}

// TestKeyIdentity_ChangingDNSKEYAnswer: the DNSKEY RRset of a zone's apex
// is asked for once as the zone's keys and once more as the answer. A key
// that only the later answer holds signs nothing.
func TestKeyIdentity_ChangingDNSKEYAnswer(t *testing.T) {
	w := buildIdentityZones(t, nil)
	for _, name := range []string{".", "test.", identityZone} {
		keyRR, key := outsider(t, name)
		later := func(records []*zone.ResourceRecord, asked int) []*zone.ResourceRecord {
			if asked == 0 {
				return records
			}
			rrset := append(ofType(records, types.TypeDNSKEY), keyRR)
			return append(rrset, signedBy(t, key, name, rrset...))
		}
		checkHonestOrRejected(t, w, "later answer", edits{{name, types.TypeDNSKEY}: later}, name, types.TypeDNSKEY)
	}
}

// TestKeyIdentity_AddedRecordsAreNotUsed: a record added to a signed RRset
// under another spelling of its owner, with the RRset's own RRSIG copied
// there, is neither answered nor taken as a denial.
func TestKeyIdentity_AddedRecordsAreNotUsed(t *testing.T) {
	for _, kind := range denialKinds {
		w := buildIdentityZones(t, kind.nsec3)
		for _, tc := range []struct {
			qname  string
			qtype  uint16
			rrtype uint16
			value  string
		}{
			{"real.ks.test.", types.TypeA, types.TypeA, "203.0.113.66"},
			{"alias.ks.test.", types.TypeA, types.TypeCNAME, "ns.ks.test."},
			{"www.d.ks.test.", types.TypeA, types.TypeDNAME, "ks.test."},
			{"real.ks.test.", types.TypeMX, types.TypeNSEC, "zz.ks.test. A RRSIG NSEC"},
			{"nope.ks.test.", types.TypeA, types.TypeNSEC, "zz.ks.test. A RRSIG NSEC"},
		} {
			resp, err := w.auth.Query(context.Background(), tc.qname, tc.qtype)
			if err != nil {
				t.Fatal(err)
			}
			for _, rr := range ofType(resp.Records, tc.rrtype) {
				for spelling, owner := range spellings(rr.Label) {
					extra := []*zone.ResourceRecord{record(t, owner, tc.rrtype, tc.value)}
					for _, sig := range ofType(resp.Records, types.TypeRRSIG) {
						if sig.Label == rr.Label && owner != rr.Label {
							extra = append(extra, relabel(sig, owner))
						}
					}
					e := func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
						return joined(extra, records)
					}
					checkHonestOrRejected(t, w, kind.name+" "+spelling, edits{{tc.qname, tc.qtype}: e}, tc.qname, tc.qtype)
				}
			}
		}
	}
}

// TestKeyIdentity_AliasTargetIsTheSignedOne: the name an alias leads to is
// the one in the RDATA its RRSIG covers, not other text in the value.
func TestKeyIdentity_AliasTargetIsTheSignedOne(t *testing.T) {
	w := buildIdentityZones(t, nil)
	for qname, rrtype := range map[string]uint16{"alias.ks.test.": types.TypeCNAME, "www.d.ks.test.": types.TypeDNAME} {
		for _, tail := range []string{" x.a.ks.test.", "\tx.a.ks.test.", "\u00a0x.a.ks.test."} {
			e := edits{{qname, types.TypeA}: func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
				for i, rr := range records {
					if rr.Type == rrtype {
						records[i] = record(t, rr.Label, rrtype, rr.Value+tail)
					}
				}
				return records
			}}
			checkHonestOrRejected(t, w, "value"+tail, e, qname, types.TypeA)
		}
	}
}

// TestKeyIdentity_OtherClass: the class is part of what an RRSIG covers. A
// record of a signed RRset sent in another class is not answered as
// verified.
func TestKeyIdentity_OtherClass(t *testing.T) {
	w := buildIdentityZones(t, nil)
	e := edits{{"real.ks.test.", types.TypeA}: func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
		other := relabel(ofType(records, types.TypeA)[0], "real.ks.test.")
		other.Class = types.ClassCHAOS
		return append(records, other)
	}}
	for _, m := range containModes {
		res := w.validate(t, edited{w.auth, e, map[question]int{}}, m.mode, "real.ks.test.", types.TypeA)
		if res.Answer == nil {
			continue
		}
		for _, rr := range res.Answer.Records {
			if rr.Class != types.ClassIN {
				t.Errorf("%s: a record of class %d is part of a %s answer", m.name, rr.Class, res.Verdict)
			}
		}
	}
}

// TestKeyIdentity_MixedCaseAnswersValidate: an answer whose owner names
// are spelled in mixed case, within one RRset too, as a server may send
// it, validates as the lower-case one does.
func TestKeyIdentity_MixedCaseAnswersValidate(t *testing.T) {
	for _, kind := range denialKinds {
		w := buildIdentityZones(t, kind.nsec3)
		for _, q := range []question{
			{"real.ks.test.", types.TypeA}, {"alias.ks.test.", types.TypeA}, {"www.d.ks.test.", types.TypeA},
			{"www.a.ks.test.", types.TypeA}, {"real.ks.test.", types.TypeMX}, {"nope.ks.test.", types.TypeA},
			{"ks.test.", types.TypeDNSKEY}, {"ks.test.", types.TypeSOA},
		} {
			for _, m := range containModes {
				want := withValues(w.validate(t, w.auth, m.mode, q.name, q.qtype))
				got := withValues(w.validate(t, mixedCase{w.auth}, m.mode, q.name, q.qtype))
				if got != want {
					t.Errorf("%s %s: %s %s = %q, want %q", kind.name, m.name, q.name, types.RRTypeName(q.qtype), got, want)
				}
			}
		}
	}
}

// mixedCase answers as the authority does, with every other record's
// owner name in upper case.
type mixedCase struct{ a verifier.Resolver }

func (r mixedCase) Query(ctx context.Context, name string, qtype uint16) (resolver.Response, error) {
	resp, err := r.a.Query(ctx, name, qtype)
	out := make([]*zone.ResourceRecord, len(resp.Records))
	for i, rr := range resp.Records {
		out[i] = rr
		if i%2 == 0 {
			out[i] = relabel(rr, strings.ToUpper(rr.Label))
		}
	}
	resp.Records = out
	return resp, err
}
