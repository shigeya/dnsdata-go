package memory_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/resolver"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/wire"
	"github.com/shigeya/dnsdata-go/zone"
)

// Each answer is judged by itself, with the verified keys of its zone: the
// records of the DS answers on the way down are not joined with those of the
// answer to the query.

// countedA is an A record whose encodings are counted.
type countedA struct {
	value   string
	encoded *int
}

func (a countedA) Clone() zone.RecordHandler { return a }

func (a countedA) WireBody(b *wire.Builder) error {
	*a.encoded++
	var octets [4]uint8
	if _, err := fmt.Sscanf(a.value, "%d.%d.%d.%d", &octets[0], &octets[1], &octets[2], &octets[3]); err != nil {
		return err
	}
	b.AppendUint16(uint16(len(octets)))
	b.AppendBytes(octets[:])
	return nil
}

// The cost of a signature check does not grow with the answers before it,
// and an RRset is put in canonical form once for all of its signatures.
func TestSeparateAnswers_LargeRRset(t *testing.T) {
	const (
		labels  = 20
		records = 100 // in each answer
		sigs    = 200
		most    = 5 * records // encodings, a few of each record of the last answer
	)
	h := buildHierarchy(t)
	auth := newAuthority(t, h, h.leaf)
	qname := strings.Repeat("a.", labels) + "example.test."
	own := h.leaf.FindRRSet("www.example.test.", types.TypeRRSIG)
	bad := withBadSigs(t, types.TypeA, sigs)
	serial := 0
	r := verifier.ResolverFunc(func(ctx context.Context, name string, qtype uint16) (resolver.Response, error) {
		if !strings.HasSuffix(name, ".example.test.") {
			return auth.Query(ctx, name, qtype)
		}
		var out []*zone.ResourceRecord
		for range records {
			serial++
			out = append(out, record(t, qname, types.TypeA, fmt.Sprintf("10.0.%d.%d", serial/256, serial%256)))
		}
		if qtype == types.TypeA {
			for _, sig := range own {
				out = append(out, relabel(sig, qname))
			}
			out = bad(out, 0)
		}
		return resolver.Response{Records: out}, nil
	})
	encoded := 0
	reg := zone.NewRegistry()
	dnssec.RegisterHandlersInto(reg)
	reg.Register(types.TypeA, func(_ *zone.ResourceRecord, value string) zone.RecordHandler {
		return countedA{value, &encoded}
	})
	anchors, err := signer.RootAnchors(h.rootKSK)
	if err != nil {
		t.Fatal(err)
	}
	v, err := verifier.NewVerifier(verifier.WithResolver(r), verifier.WithTrustAnchors(anchors),
		verifier.WithClock(func() time.Time { return now }), verifier.WithRegistry(reg))
	if err != nil {
		t.Fatal(err)
	}
	if res := validate(t, v, qname, types.TypeA); res.Verdict != verifier.VerdictBogus {
		t.Errorf("Verdict = %v (%s), want Bogus", res.Verdict, res.ReasonCode)
	}
	if encoded == 0 || encoded > most {
		t.Errorf("%d encodings of A records, want some and at most %d", encoded, most)
	}
}

// A check over an RRset of more than 64 KiB in the form that is signed counts
// once for each 64 KiB begun. The RRset itself still validates.
func TestSeparateAnswers_LargeRRsetCountsMore(t *testing.T) {
	const (
		records = 300
		octets  = 16 + 2 + 2 + 4 + 2 + 2 + 255 // name, type, class, TTL, RDLENGTH, preference, exchange
		units   = (records*octets + 1<<16 - 1) / (1 << 16)
		own     = 8 + units // the rest of the walk, and the RRset's own signature
		most    = (maxSigChecks - own) / units
	)
	h := buildHierarchy(t)
	label := strings.Repeat("x", 63)
	target := strings.Join([]string{label, label, label, label[:61]}, ".") + "."
	rrset := make([]*zone.ResourceRecord, records)
	for i := range rrset {
		rrset[i] = record(t, "m.example.test.", types.TypeMX, fmt.Sprintf("%d %s", i, target))
	}
	_, key := seededKey(t, "example.test.", "example-ksk")
	q := question{"m.example.test.", types.TypeMX}
	for _, added := range []int{0, most, most + 1} {
		answer := joined(rrset, []*zone.ResourceRecord{signedBy(t, key, "example.test.", rrset...)})
		if added > 0 {
			answer = withBadSigs(t, types.TypeMX, added)(answer, 0)
		}
		res := validate(t, hashLimitVerifier(t, h, edits{q: replacing(answer...)}, verifier.CutByLabel), q.name, q.qtype)
		if added > most {
			checkBeyondLimit(t, res)
		} else if res.Verdict != verifier.VerdictSecure {
			t.Errorf("%d signatures added: Verdict = %v (%s), want Secure", added, res.Verdict, res.ReasonCode)
		}
	}
}

// An RRset of 64 KiB in the form that is signed counts once, and one of an
// octet more twice. The signatures that fill the limit are over another
// RRset.
func TestSeparateAnswers_LargeRRsetBoundary(t *testing.T) {
	const (
		qname    = "m.example.test."
		overhead = 16 + 2 + 2 + 4 + 2 // name, type, class, TTL, RDLENGTH
		rest     = 8                  // the checks of the rest of the walk
	)
	_, key := seededKey(t, "example.test.", "example-ksk")
	for _, tc := range []struct{ octets, counts int }{{1 << 16, 1}, {1<<16 + 1, 2}} {
		h := buildHierarchy(t)
		rr := record(t, qname, types.TypeTXT, txtOfSize(tc.octets-overhead))
		sig := signedBy(t, key, "example.test.", rr)
		for _, added := range []int{maxSigChecks - rest - tc.counts, maxSigChecks - rest - tc.counts + 1} {
			e := edits{
				{qname, types.TypeTXT}:          replacing(rr, sig),
				{"example.test.", types.TypeDS}: withBadSigs(t, types.TypeDS, added),
			}
			res := validate(t, hashLimitVerifier(t, h, e, verifier.CutByLabel), qname, types.TypeTXT)
			if rest+tc.counts+added > maxSigChecks {
				checkBeyondLimit(t, res)
			} else if res.Verdict != verifier.VerdictSecure {
				t.Errorf("%d octets, %d signatures added: Verdict = %v (%s), want Secure", tc.octets, added, res.Verdict, res.ReasonCode)
			}
		}
	}
}

// dsRRsetOfSize returns the DS RRset of example.test. in the zone test., with
// two DS records of an unassigned digest type more: octets octets in the form
// that is signed.
func dsRRsetOfSize(t *testing.T, h *hierarchy, octets int) []*zone.ResourceRecord {
	t.Helper()
	const (
		overhead = 14 + 2 + 2 + 4 + 2 // name, type, class, TTL, RDLENGTH
		own      = overhead + 4 + 32  // the DS of the zone, with a SHA-256 digest
		fixed    = 4                  // key tag, algorithm, digest type
	)
	rrset := joined(h.tld.FindRRSet("example.test.", types.TypeDS))
	digests := octets - own - 2*(overhead+fixed)
	for i, size := range []int{digests / 2, digests - digests/2} {
		rrset = append(rrset, record(t, "example.test.", types.TypeDS, fmt.Sprintf("%d 13 250 %s", i+1, strings.Repeat("ab", size))))
	}
	return rrset
}

// What an RRset has beyond the first 64 KiB counts for each answer that
// carries it, also when no check is made of it: when its signatures were
// checked before, and when they name no key. An RRset of 64 KiB counts nothing
// more. The counts are those of every sibling implementation.
func TestSeparateAnswers_LargeRRsetWithoutChecks(t *testing.T) {
	_, key := seededKey(t, "test.", "test-ksk")
	for _, tc := range []struct{ octets, again, noKey int }{
		// The rest of the walk through the alias, which asks for the DS
		// twice, is 12 checks, and that of the walk up to the DS 5.
		{1 << 16, 12 + 1, 5 + 1},
		{1<<16 + 1, 12 + 2 + 1, 5 + 1},
		{1<<17 + 1, 12 + 3 + 2, 5 + 2},
	} {
		h := buildHierarchy(t)
		rrset := dsRRsetOfSize(t, h, tc.octets)
		sig := signedBy(t, key, "test.", rrset...)
		for _, answer := range []struct {
			name string
			sig  *zone.ResourceRecord
			own  int // the checks made without those added
			want verifier.Verdict
		}{
			{"again", sig, tc.again, verifier.VerdictSecure},
			{"no key", brokenSig(sig, map[int]string{sigFieldKeyTag: "1"}), tc.noKey, verifier.VerdictBogus},
		} {
			for _, added := range []int{maxSigChecks - answer.own, maxSigChecks - answer.own + 1} {
				e := edits{
					{"example.test.", types.TypeDS}: replacing(append(joined(rrset), answer.sig)...),
					{"test.", types.TypeDS}:         withBadSigs(t, types.TypeDS, added),
				}
				res := validate(t, hashLimitVerifier(t, h, e, verifier.CutByLabel), "alias.example.test.", types.TypeA)
				if answer.own+added > maxSigChecks {
					checkBeyondLimit(t, res)
				} else if res.Verdict != answer.want || res.ReasonCode == verifier.CodeSigCheckLimit {
					t.Errorf("%s, %d octets, %d signatures added: Verdict = %v (%s), want %v within the limit",
						answer.name, tc.octets, added, res.Verdict, res.ReasonCode, answer.want)
				}
			}
		}
	}
}

// Of NSECs with one that does not encode, here with a name of more than 255
// octets, the ones before it count: they were encoded to find out.
func TestSeparateAnswers_LargeRRsetThatDoesNotEncode(t *testing.T) {
	const (
		qname  = "www.example.test."
		octets = 18 + 2 + 2 + 4 + 2 + 255 + 3 // name, type, class, TTL, RDLENGTH, next name, types
		rest   = 8                            // the checks of the rest of the walk
	)
	h := buildHierarchy(t)
	_, key := seededKey(t, "example.test.", "example-ksk")
	label := strings.Repeat("x", 63)
	next := strings.Join([]string{label[:59], label, label, label[:61]}, ".") + "."
	for _, tc := range []struct{ octets, sig, noKey int }{
		{1 << 16, 1, 1},
		{2 << 16, 2, 1},
		{3 << 16, 3, 2},
	} {
		rrset := make([]*zone.ResourceRecord, tc.octets/octets)
		for i := range rrset {
			rrset[i] = record(t, qname, types.TypeNSEC, fmt.Sprintf("%04d%s A", i, next))
		}
		sig := signedBy(t, key, "example.test.", rrset...)
		rrset = append(rrset, record(t, qname, types.TypeNSEC, strings.Repeat("a.", 128)+" A"))
		for _, answer := range []struct {
			sig *zone.ResourceRecord
			own int
		}{
			{sig, rest + tc.sig},
			{brokenSig(sig, map[int]string{sigFieldKeyTag: "1"}), rest + tc.noKey},
		} {
			for _, added := range []int{maxSigChecks - answer.own, maxSigChecks - answer.own + 1} {
				e := edits{
					{qname, types.TypeMX}:           replacing(append(joined(rrset), answer.sig)...),
					{"example.test.", types.TypeDS}: withBadSigs(t, types.TypeDS, added),
				}
				res := validate(t, hashLimitVerifier(t, h, e, verifier.CutByLabel), qname, types.TypeMX)
				if answer.own+added > maxSigChecks {
					checkBeyondLimit(t, res)
				} else if res.Verdict != verifier.VerdictIndeterminate {
					t.Errorf("%d octets, %d signatures added: Verdict = %v (%s), want Indeterminate",
						tc.octets, added, res.Verdict, res.ReasonCode)
				}
			}
		}
	}
}

// txtOfSize returns the value of a TXT record with octets octets of RDATA.
func txtOfSize(octets int) string {
	const most = 256 // of one string, with its length
	var out []string
	for ; octets > 0; octets -= most {
		out = append(out, `"`+strings.Repeat("x", min(octets, most)-1)+`"`)
	}
	return strings.Join(out, " ")
}

// The NSEC3s of one answer are not tested again at each step after it: one
// with a salt of its own in each answer costs a hash of the name asked for
// and of its ancestors, not of every name below as well.
func TestSeparateAnswers_StepsDoNotAddUp(t *testing.T) {
	const labels = 60
	h := buildHierarchyWith(t, &signer.NSEC3Options{})
	qname := strings.Repeat("a.", labels) + "nope.example.test."
	extra := unsignedNSEC3s(t, "example.test.", labels)
	e := edits{}
	for i := range labels {
		name := strings.Repeat("a.", i) + "nope.example.test."
		e[question{name, types.TypeDS}] = prepending(extra[i : i+1])
	}
	res := validate(t, hashLimitVerifier(t, h, e, verifier.CutByLabel), qname, types.TypeA)
	if res.Verdict != verifier.VerdictSecureNXDomain {
		t.Errorf("Verdict = %v (%s), want SecureNXDomain", res.Verdict, res.ReasonCode)
	}
}

// rotating answers each query from the next of its authorities.
type rotating struct {
	authorities []verifier.Resolver
	asked       *int
}

func (r rotating) Query(ctx context.Context, name string, qtype uint16) (resolver.Response, error) {
	a := r.authorities[*r.asked%len(r.authorities)]
	*r.asked++
	return a.Query(ctx, name, qtype)
}

// A server that signs every answer when it is asked gives the same RRsets
// with other signatures each time. The longest name has the most answers.
func TestSeparateAnswers_SignedForEachAnswer(t *testing.T) {
	const authorities = 140 // more than one walk asks
	for _, kind := range denialKinds[:2] {
		h := buildHierarchyWith(t, kind.nsec3)
		r := rotating{asked: new(int)}
		for i := range authorities {
			leaf := signWith(t, h.leafUnsigned, "example.test.", h.leafKeys, signer.Options{
				Inception: inception.Add(time.Duration(i) * time.Second), Expiration: expiration, NSEC3: kind.nsec3})
			r.authorities = append(r.authorities, newAuthority(t, h, leaf))
		}
		for _, m := range containModes {
			*r.asked = 0
			v := wildcardProof{rootKSK: h.rootKSK}.verifier(t, r, m.mode)
			if res := validate(t, v, longestName("nope"), types.TypeA); res.Verdict != verifier.VerdictSecureNXDomain {
				t.Errorf("%s %s: Verdict = %v (%s), want SecureNXDomain", kind.name, m.name, res.Verdict, res.ReasonCode)
			}
		}
	}
}

// signedLeaf returns a record of example.test. with an RRSIG over it by the
// zone.
func signedLeaf(t *testing.T, owner string, rrtype uint16, value string) []*zone.ResourceRecord {
	t.Helper()
	_, key := seededKey(t, "example.test.", "example-ksk")
	rr := record(t, owner, rrtype, value)
	return []*zone.ResourceRecord{rr, signedBy(t, key, "example.test.", rr)}
}

// A server that makes the denial for each query lists other types in the
// NSEC of one name, depending on the type asked for.
func TestSeparateAnswers_NSECMadeForTheQuery(t *testing.T) {
	h := buildHierarchy(t)
	const qname, next = "www.example.test.", `\000.www.example.test.`
	e := edits{
		{qname, types.TypeDS}: replacing(signedLeaf(t, qname, types.TypeNSEC, next+" A MX TXT RRSIG NSEC")...),
		{qname, types.TypeMX}: replacing(signedLeaf(t, qname, types.TypeNSEC, next+" A TXT RRSIG NSEC CAA")...),
	}
	for _, m := range containModes {
		if res := validate(t, hashLimitVerifier(t, h, e, m.mode), qname, types.TypeMX); res.Verdict != verifier.VerdictSecureNoData {
			t.Errorf("%s: Verdict = %v (%s), want SecureNoData", m.name, res.Verdict, res.ReasonCode)
		}
	}
}

// An NSEC may list no types. The signature covers the types that were read, so
// one that was not is not taken to be absent.
func TestSeparateAnswers_NSECWithoutTypes(t *testing.T) {
	h := buildHierarchy(t)
	const qname, next = "www.example.test.", `\000.www.example.test.`
	withMX := signedLeaf(t, qname, types.TypeNSEC, next+" MX")[1]
	for _, tc := range []struct {
		name   string
		answer []*zone.ResourceRecord
		want   verifier.Verdict
	}{
		{"none", signedLeaf(t, qname, types.TypeNSEC, next), verifier.VerdictSecureNoData},
		{"one left out", []*zone.ResourceRecord{record(t, qname, types.TypeNSEC, next), withMX}, verifier.VerdictIndeterminate},
		{"one not read", []*zone.ResourceRecord{record(t, qname, types.TypeNSEC, next+" NOSUCHTYPE"), withMX}, verifier.VerdictIndeterminate},
	} {
		for _, m := range containModes {
			e := edits{{qname, types.TypeMX}: replacing(tc.answer...)}
			if res := validate(t, hashLimitVerifier(t, h, e, m.mode), qname, types.TypeMX); res.Verdict != tc.want {
				t.Errorf("%s, %s: Verdict = %v (%s), want %v", tc.name, m.name, res.Verdict, res.ReasonCode, tc.want)
			}
		}
	}
}

// A CNAME whose target is chosen for each answer. The one followed is that
// of the answer to the query.
func TestSeparateAnswers_ChangingCNAME(t *testing.T) {
	h := buildHierarchy(t)
	const qname = "alias.example.test."
	e := edits{
		{qname, types.TypeDS}: replacing(signedLeaf(t, qname, types.TypeCNAME, "www.example.test.")...),
		{qname, types.TypeA}:  replacing(signedLeaf(t, qname, types.TypeCNAME, "ns1.example.test.")...),
	}
	for _, m := range containModes {
		res := validate(t, hashLimitVerifier(t, h, e, m.mode), qname, types.TypeA)
		if got, want := withValues(res), "secure 192.0.2.1"; got != want {
			t.Errorf("%s: %s, want %s", m.name, got, want)
		}
	}
}

// The SOA of a zone that was updated between two answers.
func TestSeparateAnswers_ChangingSOA(t *testing.T) {
	h := buildHierarchy(t)
	const qname = "www.example.test."
	soa := signedLeaf(t, "example.test.", types.TypeSOA, "ns1.example.test. hostmaster.example.test. 2 7200 3600 1209600 300")
	e := edits{{qname, types.TypeMX}: func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
		out := joined(soa)
		for _, rr := range records {
			if rr.Label != "example.test." {
				out = append(out, rr)
			}
		}
		return out
	}}
	for _, m := range containModes {
		res := validate(t, hashLimitVerifier(t, h, e, m.mode), qname, types.TypeMX)
		if res.Verdict != verifier.VerdictSecureNoData || res.NegativeSOA == nil {
			t.Errorf("%s: Verdict = %v (%s), SOA %v, want SecureNoData with one", m.name, res.Verdict, res.ReasonCode, res.NegativeSOA)
		}
	}
}

// The outcome of a check is kept for the RRset it was made of. The alias is in
// the zone of its target, so its answers are asked for twice; the second time
// the RRSIGs that verified come with another RRset.
func TestSeparateAnswers_RRSIGWithAnotherRRset(t *testing.T) {
	const zoneName = "example.test."
	type edit = func([]*zone.ResourceRecord, int) []*zone.ResourceRecord
	h := buildHierarchy(t)
	key, _ := seededKey(t, zoneName, "added-key")
	ds := record(t, zoneName, types.TypeDS, "1 13 2 "+strings.Repeat("ab", 32))
	inClassCH := func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
		out := make([]*zone.ResourceRecord, len(records))
		for i, rr := range records {
			out[i] = &zone.ResourceRecord{Label: rr.Label, TTL: rr.TTL, Class: 3, Type: rr.Type, Value: rr.Value}
		}
		return out
	}
	withoutLastKey := func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
		keys := ofType(records, types.TypeDNSKEY)
		return slices.DeleteFunc(slices.Clone(records), func(rr *zone.ResourceRecord) bool { return rr == keys[len(keys)-1] })
	}
	reversed := func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
		out := slices.Clone(records)
		slices.Reverse(out)
		return out
	}
	twice := func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord { return joined(records, records) }
	for _, tc := range []struct {
		name   string
		rrtype uint16
		edit   edit
		want   verifier.Verdict
	}{
		{"a DNSKEY added", types.TypeDNSKEY, adding(key), verifier.VerdictBogus},
		{"a DNSKEY left out", types.TypeDNSKEY, withoutLastKey, verifier.VerdictBogus},
		{"the DNSKEYs in another class", types.TypeDNSKEY, inClassCH, verifier.VerdictBogus},
		{"a DS added", types.TypeDS, adding(ds), verifier.VerdictBogus},
		{"the DS in another class", types.TypeDS, inClassCH, verifier.VerdictBogus},
		// The same RRsets.
		{"the DNSKEYs in another order", types.TypeDNSKEY, reversed, verifier.VerdictSecure},
		{"the DNSKEYs twice", types.TypeDNSKEY, twice, verifier.VerdictSecure},
		{"the DS twice", types.TypeDS, twice, verifier.VerdictSecure},
	} {
		changed := false
		e := edits{{zoneName, tc.rrtype}: func(records []*zone.ResourceRecord, asked int) []*zone.ResourceRecord {
			if asked == 0 {
				return records
			}
			changed = true
			return tc.edit(records, asked)
		}}
		res := validate(t, hashLimitVerifier(t, h, e, verifier.CutByLabel), "alias.example.test.", types.TypeA)
		if res.Verdict != tc.want || !changed {
			t.Errorf("%s: Verdict = %v (%s), asked again %v, want %v", tc.name, res.Verdict, res.ReasonCode, changed, tc.want)
		}
	}
}

// The DNSKEYs at an apex are those the walk verified, with the signatures
// that came with them, also when the answer to the query has others.
func TestSeparateAnswers_ChangingDNSKEYs(t *testing.T) {
	h := buildHierarchy(t)
	added, _ := seededKey(t, "example.test.", "added-key")
	_, ksk := seededKey(t, "example.test.", "example-ksk")
	later := func(records []*zone.ResourceRecord, asked int) []*zone.ResourceRecord {
		if asked == 0 {
			return records
		}
		rrset := append(ofType(records, types.TypeDNSKEY), added)
		return append(rrset, signedBy(t, ksk, "example.test.", rrset...))
	}
	e := edits{{"example.test.", types.TypeDNSKEY}: later}
	res := validate(t, hashLimitVerifier(t, h, e, verifier.CutByLabel), "example.test.", types.TypeDNSKEY)
	if res.Verdict != verifier.VerdictSecure || len(res.Answer.Records) != len(h.leafKeys) {
		t.Errorf("Verdict = %v (%s), %+v, want Secure with %d keys", res.Verdict, res.ReasonCode, res.Answer, len(h.leafKeys))
	}
}
