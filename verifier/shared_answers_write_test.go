package verifier_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/zone"
)

// This file makes testdata/verifier_answers.json, with new keys and
// signatures each time:
//
//	go test ./verifier -run TestSharedAnswers -update-answers
//
// The outcome of each case is written here by hand, not taken from a run.

const (
	answersNow   = 1_800_000_000 // 2027-01-15
	answersStart = answersNow - 3600
	answersEnd   = answersNow + 86400
	epochWrap    = 1 << 32 // 2106-02-07: the 32-bit times start again at 0
	classIN      = 1
	classCH      = 3
	apexTypes    = "NS SOA RRSIG DNSKEY NSEC3PARAM"
)

// answersZones is the hierarchy: the root and test., one key each.
type answersZones struct {
	t          *testing.T
	root, test *signedZone
}

type lookups = []answersResponse

func writeAnswers(t *testing.T, path string) {
	t.Helper()
	z := &answersZones{t: t, root: newSignedZone(t, ".", answersStart, answersEnd), test: newSignedZone(t, "test.", answersStart, answersEnd)}
	anchors := makeTrustAnchor(t, z.root.key).DS
	cases := slices.Concat(z.classCases(), z.timeCases(), z.ttlCases(), z.nsec3Cases(), z.conflictCases(), z.bitmapCases())
	for i := range cases {
		cases[i].Anchors = anchors
	}
	file := answersFile{Source: "dnsdata-go, go test ./verifier -run TestSharedAnswers -update-answers", Cases: cases}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func rec(name string, ttl uint32, class uint16, rrtype, value string) answersRecord {
	return answersRecord{Name: name, TTL: ttl, Class: class, Type: rrtype, Value: value}
}

func in(name, rrtype, value string) answersRecord { return rec(name, 300, classIN, rrtype, value) }

// signed returns the RRset with an RRSIG over it by s, of its class and TTL.
func (z *answersZones) signed(s *signedZone, start, end int64, rrset ...answersRecord) []answersRecord {
	z.t.Helper()
	tmp := dnssec.NewZone()
	for _, r := range rrset {
		rr, err := zone.NewResourceRecord(r.Name, r.TTL, r.Class, r.Type, r.Value)
		if err != nil {
			z.t.Fatal(err)
		}
		tmp.AddRR(rr)
	}
	first := rrset[0]
	rrtype, err := types.StringToRRType(first.Type)
	if err != nil {
		z.t.Fatal(err)
	}
	// The times are 32-bit fields.
	sig, err := tmp.SignRR(first.Name, first.TTL, rrtype, s.key, int64(uint32(start)), int64(uint32(end)))
	if err != nil || sig == nil {
		z.t.Fatalf("SignRR %s %s: %v", first.Name, first.Type, err)
	}
	return append(slices.Clone(rrset), rec(first.Name, first.TTL, first.Class, "RRSIG", sig.Value))
}

func (z *answersZones) byTest(rrset ...answersRecord) []answersRecord {
	return z.signed(z.test, answersStart, answersEnd, rrset...)
}

func (z *answersZones) keyRecord(s *signedZone, class uint16) answersRecord {
	return rec(s.name, 300, class, "DNSKEY", s.z.FindRRSet(s.name, types.TypeDNSKEY)[0].Value)
}

func (z *answersZones) dsOfTest() answersRecord {
	input, err := z.test.key.DSDigestData()
	if err != nil {
		z.t.Fatal(err)
	}
	return in("test.", "DS", fmt.Sprintf("%d %d 2 %X", z.test.key.KeyTag, z.test.key.Algorithm, sha256.Sum256(input)))
}

// chain is the answers down to the keys of test., signed from start to end.
func (z *answersZones) chain(start, end int64) lookups {
	return lookups{
		{".", "DNSKEY", z.signed(z.root, start, end, z.keyRecord(z.root, classIN))},
		{"test.", "DS", z.signed(z.root, start, end, z.dsOfTest())},
		{"test.", "DNSKEY", z.signed(z.test, start, end, z.keyRecord(z.test, classIN))},
	}
}

func (z *answersZones) validChain() lookups { return z.chain(answersStart, answersEnd) }

// at is a case at answersNow: the valid chain, and records as the answer to
// the query.
func (z *answersZones) at(name, qname, qtype string, records []answersRecord, want answersWant) answersCase {
	return answersCase{Name: name, Now: answersNow, QName: qname, QType: qtype,
		Responses: append(z.validChain(), answersResponse{qname, qtype, records}), Want: want}
}

const www, addr = "www.test.", "192.0.2.1"

func (z *answersZones) classCases() []answersCase {
	a := in(www, "A", addr)
	sigOfCH := z.byTest(a)
	sigOfCH[1].Class = classCH
	keysOfCH := z.at("class: the DNSKEY RRset of a zone is of class CH", www, "A", z.byTest(a), answersWant{Verdict: "bogus", ReasonCode: "no-dnskey"})
	keysOfCH.Responses[2].Records = z.byTest(z.keyRecord(z.test, classCH))
	return []answersCase{
		z.at("class: the RRSIG is of class CH", www, "A", sigOfCH, answersWant{Verdict: "bogus", ReasonCode: "no-rrsig"}),
		keysOfCH,
		z.at("class: the answer is of class CH", www, "A", z.byTest(rec(www, 300, classCH, "A", addr)), answersWant{Verdict: "indeterminate"}),
		z.at("class: records of class CH next to the answer", www, "A",
			slices.Concat(z.byTest(rec(www, 300, classCH, "A", "192.0.2.2")), z.byTest(a)), answersWant{Verdict: "secure", TTLs: []uint32{300}}),
	}
}

func (z *answersZones) timeCases() []answersCase {
	at := func(name string, now, start, end int64, want answersWant) answersCase {
		return answersCase{Name: name, Now: now, QName: www, QType: "A", Want: want,
			Responses: append(z.chain(start, end), answersResponse{www, "A", z.signed(z.test, start, end, in(www, "A", addr))})}
	}
	return []answersCase{
		at("time: after the 32-bit times start again, signed before", epochWrap+10, epochWrap-3600, epochWrap+86400,
			answersWant{Verdict: "secure", TTLs: []uint32{300}}),
		at("time: before the 32-bit times start again, expires after", epochWrap-5, epochWrap-3600, epochWrap+100,
			answersWant{Verdict: "secure", TTLs: []uint32{105}}),
		at("time: expired just before the 32-bit times start again", epochWrap+10, epochWrap-3600, epochWrap-10,
			answersWant{Verdict: "bogus", ReasonCode: "sig-expired"}),
		at("time: valid only after the 32-bit times start again", epochWrap-10, epochWrap+10, epochWrap+3600,
			answersWant{Verdict: "bogus", ReasonCode: "sig-not-yet-valid"}),
		z.at("time: expires more than 2^31 seconds from now", www, "A",
			z.signed(z.test, answersStart, answersNow+1<<31+100, in(www, "A", addr)), answersWant{Verdict: "bogus", ReasonCode: "sig-expired"}),
	}
}

// withSigTTL returns records with the TTL of their RRSIGs changed.
func withSigTTL(records []answersRecord, ttl uint32) []answersRecord {
	out := slices.Clone(records)
	for i := range out {
		if out[i].Type == "RRSIG" {
			out[i].TTL = ttl
		}
	}
	return out
}

func (z *answersZones) ttlCases() []answersCase {
	a := in(www, "A", addr)
	short := uint32(10)
	soa := in("test.", "SOA", "ns.test. root.test. 1 3600 600 86400 300")
	return []answersCase{
		z.at("ttl: that of the RRSIG is shorter", www, "A", withSigTTL(z.byTest(a), short), answersWant{Verdict: "secure", TTLs: []uint32{short}}),
		z.at("ttl: the longer of two RRSIGs", www, "A",
			slices.Concat(withSigTTL(z.byTest(a), short), withSigTTL(z.byTest(a)[1:], 200)), answersWant{Verdict: "secure", TTLs: []uint32{200}}),
		z.at("ttl: that of the RRSIG over the SOA of a denial is shorter", nope, "A",
			slices.Concat(z.nxdomain(), withSigTTL(z.byTest(soa), short)), answersWant{Verdict: "secure-nxdomain", NegativeTTL: &short}),
	}
}

const nope = "nope.test."

// hashOf is H(name) + delta, without a salt or further iterations.
func (z *answersZones) hashOf(name string, delta int64) []byte {
	z.t.Helper()
	hash, err := dnssec.ComputeNSEC3Hash(name, 1, 0, nil)
	if err != nil {
		z.t.Fatal(err)
	}
	n := new(big.Int).Add(new(big.Int).SetBytes(hash), big.NewInt(delta))
	return n.FillBytes(make([]byte, len(hash)))
}

func b32(hash []byte) string {
	return strings.ToLower(base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(hash))
}

func nsec3(owner, next []byte, under, bitmap string) answersRecord {
	return in(b32(owner)+"."+under, "NSEC3", strings.TrimSpace("1 0 0 - "+b32(next)+" "+bitmap))
}

// matches is an NSEC3 at name with bitmap; covers one around it, from delta
// before it to delta after it.
func (z *answersZones) matches(name, bitmap string) answersRecord {
	return nsec3(z.hashOf(name, 0), z.hashOf(name, 1), "test.", bitmap)
}

func (z *answersZones) covers(name string, delta int64) answersRecord {
	return nsec3(z.hashOf(name, -delta), z.hashOf(name, delta), "test.", "A RRSIG")
}

// nxdomain is the denial of nope.test. nxdomainWith has another NSEC3 for
// the closest encloser, or for the next closer name.
func (z *answersZones) nxdomain() []answersRecord {
	return z.nxdomainWith(z.byTest(z.matches("test.", apexTypes)), z.byTest(z.covers(nope, 1)))
}

func (z *answersZones) nxdomainWith(encloser, nextCloser []answersRecord) []answersRecord {
	return slices.Concat(encloser, nextCloser, z.byTest(z.covers("*.test.", 1)))
}

func (z *answersZones) nsec3Cases() []answersCase {
	const half = 10 // octets
	apex := z.byTest(z.matches("test.", apexTypes))
	notUsed := answersWant{Verdict: "indeterminate"}
	next := func(name string, r answersRecord) answersCase {
		return z.at(name, nope, "A", z.nxdomainWith(apex, z.byTest(r)), notUsed)
	}
	delegation := func(name string, proof answersRecord) answersCase {
		c := z.at(name, "www.sub.test.", "A", nil, notUsed)
		c.Responses = append(c.Responses, answersResponse{"sub.test.", "DS", z.byTest(proof)})
		return c
	}
	insecure := delegation("nsec3: a delegation without DS", z.matches("sub.test.", "NS"))
	insecure.Want = answersWant{Verdict: "insecure", ReasonCode: "no-ds"}
	return []answersCase{
		z.at("nsec3: a denial", nope, "A", z.nxdomain(), answersWant{Verdict: "secure-nxdomain"}),
		next("nsec3: an owner that is not right below the apex", nsec3(z.hashOf(nope, -1), z.hashOf(nope, 1), "x.test.", "A RRSIG")),
		next("nsec3: an owner hash that is too short", nsec3(z.hashOf(nope, -1)[:half], z.hashOf(nope, 1), "test.", "A RRSIG")),
		next("nsec3: a next hash that is too short", nsec3(z.hashOf(nope, -1), append(z.hashOf(nope, 0)[:half-1], 0xff), "test.", "A RRSIG")),
		z.at("nsec3: NS without SOA at the apex", nope, "A",
			z.nxdomainWith(z.byTest(z.matches("test.", "NS RRSIG DNSKEY NSEC3PARAM")), z.byTest(z.covers(nope, 1))), notUsed),
		insecure,
		delegation("nsec3: a delegation with a CNAME", z.matches("sub.test.", "NS CNAME")),
		delegation("nsec: a delegation with a CNAME", in("sub.test.", "NSEC", "z.test. NS CNAME RRSIG NSEC")),
	}
}

// conflictCases have NSEC3s of which one zone has only one, in both orders.
func (z *answersZones) conflictCases() []answersCase {
	encloser := z.byTest(z.matches("test.", apexTypes), z.matches("test.", "DNAME "+apexTypes))
	near, far := z.byTest(z.covers(nope, 1)), z.byTest(z.covers(nope, 2))
	apex := z.byTest(z.matches("test.", apexTypes))
	owner := func(r []answersRecord) string { return r[0].Name }
	reason := fmt.Sprintf("NSEC3 at %s matches closest encloser test.; %s covers next-closer %s; %s covers wildcard *.test.",
		owner(apex), owner(far), nope, z.covers("*.test.", 1).Name)
	proven := answersWant{Verdict: "secure-nxdomain", NegativeReason: reason}
	notUsed := answersWant{Verdict: "indeterminate"}
	swapped := []answersRecord{encloser[1], encloser[0], encloser[2]}

	// NSECs: of two owners, and of one, where one says that nope.test. is an
	// empty non-terminal.
	m, n := z.byTest(in("m.test.", "NSEC", "z.test. A RRSIG NSEC")), z.byTest(in("n.test.", "NSEC", "p.test. A RRSIG NSEC"))
	noWildcard := z.byTest(in("test.", "NSEC", "a.test. "+apexTypes))
	byM := answersWant{Verdict: "secure-nxdomain", NegativeReason: "NSEC at m.test. covers nope.test., NSEC at test. denies wildcard *.test."}
	one := z.byTest(in("m.test.", "NSEC", "x.nope.test. A RRSIG NSEC"), in("m.test.", "NSEC", "z.test. A RRSIG NSEC"))
	other := []answersRecord{one[1], one[0], one[2]}
	empty := answersWant{Verdict: "secure-nodata"}
	return []answersCase{
		z.at("order: a closest encloser with and without DNAME", nope, "A", z.nxdomainWith(encloser, near), notUsed),
		z.at("order: a closest encloser with and without DNAME, the other way", nope, "A", z.nxdomainWith(swapped, near), notUsed),
		z.at("order: two NSEC3s cover the next closer name", nope, "A", z.nxdomainWith(apex, slices.Concat(near, far)), proven),
		z.at("order: two NSEC3s cover the next closer name, the other way", nope, "A", z.nxdomainWith(apex, slices.Concat(far, near)), proven),
		z.at("order: two NSECs cover the name", nope, "A", slices.Concat(m, n, noWildcard), byM),
		z.at("order: two NSECs cover the name, the other way", nope, "A", slices.Concat(n, m, noWildcard), byM),
		z.at("order: two NSECs of one owner", nope, "A", slices.Concat(one, noWildcard), empty),
		z.at("order: two NSECs of one owner, the other way", nope, "A", slices.Concat(other, noWildcard), empty),
	}
}

// bitmapCases ask for a type that every NSEC lists (RFC 4035 §5.4).
func (z *answersZones) bitmapCases() []answersCase {
	denial := func(bitmap string) []answersRecord {
		return slices.Concat(z.byTest(in("m.test.", "NSEC", "z.test. A RRSIG NSEC")), z.byTest(in("*.test.", "NSEC", "a.test. "+bitmap)))
	}
	return []answersCase{
		z.at("bitmap: a wildcard without TXT", nope, "TXT", denial("A RRSIG NSEC"), answersWant{Verdict: "secure-nodata"}),
		z.at("bitmap: a wildcard whose NSEC lacks RRSIG", nope, "RRSIG", denial("A NSEC"), answersWant{Verdict: "indeterminate"}),
		z.at("bitmap: a wildcard whose NSEC lacks NSEC", nope, "NSEC", denial("A RRSIG"), answersWant{Verdict: "indeterminate"}),
	}
}
