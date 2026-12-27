package memory_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

// The signatures remembered change the time only: every validation has the
// same Result, whatever was validated before it.

// resultText is all that Validate returns, as text.
func resultText(t testing.TB, v *verifier.Verifier, q question) string {
	t.Helper()
	res, err := v.Validate(context.Background(), q.name, q.qtype)
	text, jsonErr := json.Marshal(res)
	if jsonErr != nil {
		t.Fatal(jsonErr)
	}
	return fmt.Sprintf("%s %v", text, err)
}

// rememberedQuestions are those of verdictCases, and others whose verdict is
// decided in a way of its own.
func rememberedQuestions() []question {
	out := []question{
		{"example.test.", types.TypeDS}, {"example.test.", types.TypeDNSKEY}, {".", types.TypeDNSKEY},
		{"www.example.test.", types.TypeRRSIG}, {"www.example.test.", types.TypeNSEC},
		{"toroot.example.test.", types.TypeA}, {"x.dn.example.test.", types.TypeA},
	}
	for _, tc := range verdictCases {
		out = append(out, question{tc.qname, tc.qtype})
	}
	return out
}

// tamperings returns edits of an answer of n records: each record left out,
// and each changed, a signature in one bit and any other as changedValue does.
func tamperings(n int) map[string]func([]*zone.ResourceRecord, int) []*zone.ResourceRecord {
	out := map[string]func([]*zone.ResourceRecord, int) []*zone.ResourceRecord{}
	for i := range n {
		out[fmt.Sprintf("record %d left out", i)] = func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
			return slices.Delete(records, i, i+1)
		}
		out[fmt.Sprintf("record %d changed", i)] = func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
			records[i] = changed(records[i])
			return records
		}
	}
	return out
}

func changed(rr *zone.ResourceRecord) *zone.ResourceRecord {
	fields := strings.Fields(rr.Value)
	last := len(fields) - 1
	if octets, err := base64.StdEncoding.DecodeString(fields[last]); rr.Type == types.TypeRRSIG && err == nil {
		octets[5] ^= 1
		return brokenSig(rr, map[int]string{last: base64.StdEncoding.EncodeToString(octets)})
	}
	return &zone.ResourceRecord{Label: rr.Label, TTL: rr.TTL, Class: rr.Class, Type: rr.Type, Value: changedValue(rr.Value)}
}

// changedValue is value with other figures, or another first letter when it
// has no 1, or a name when it has neither (the root).
func changedValue(value string) string {
	if strings.Contains(value, "1") {
		return strings.ReplaceAll(value, "1", "2")
	}
	first := strings.IndexFunc(value, unicode.IsLetter)
	if first < 0 {
		return "changed."
	}
	other := "a"
	if value[first] == 'a' || value[first] == 'A' {
		other = "b"
	}
	return value[:first] + other + value[first+1:]
}

// One VerifiedSignatures is used for every question, in both orders and with
// both ways to find the zone cuts, and then for answers that were changed.
func TestVerifiedSignatures_SameResults(t *testing.T) {
	for _, kind := range denialKinds {
		t.Run(kind.name, func(t *testing.T) {
			h := buildHierarchyWith(t, kind.nsec3)
			remembered := dnssec.NewVerifiedSignatures()
			compare := func(what string, e edits, mode verifier.CutDiscovery, q question) {
				t.Helper()
				want := resultText(t, hashLimitVerifier(t, h, e, mode), q)
				got := resultText(t, hashLimitVerifier(t, h, e, mode, verifier.WithVerifiedSignatures(remembered)), q)
				if got != want {
					t.Errorf("%s: %s %s, with the signatures remembered:\n%s\nwithout:\n%s", what, q.name, types.RRTypeName(q.qtype), got, want)
				}
			}
			questions := rememberedQuestions()
			backwards := slices.Clone(questions)
			slices.Reverse(backwards)
			for _, m := range containModes {
				for _, q := range slices.Concat(questions, backwards) {
					compare(m.name, nil, m.mode, q)
				}
			}
			if remembered.Len() == 0 {
				t.Fatal("no signature is remembered")
			}
			a := newAuthority(t, h, h.leaf)
			for _, q := range questions {
				for _, at := range []question{q, {"example.test.", types.TypeDS}, {"example.test.", types.TypeDNSKEY}, {".", types.TypeDNSKEY}} {
					resp, err := a.Query(context.Background(), at.name, at.qtype)
					if err != nil {
						t.Fatal(err)
					}
					for _, rr := range resp.Records {
						if changed(rr).Value == rr.Value {
							t.Fatalf("%s is not changed: %s", types.RRTypeName(rr.Type), rr.Value)
						}
					}
					for what, edit := range tamperings(len(resp.Records)) {
						for _, m := range containModes {
							compare(fmt.Sprintf("%s, %s %s %s", m.name, at.name, types.RRTypeName(at.qtype), what), edits{at: edit}, m.mode, q)
						}
					}
				}
			}
		})
	}
}

// Each signature that a validation needs is remembered, those of every zone,
// and none is added by the same validation again.
func TestVerifiedSignatures_Reused(t *testing.T) {
	nsec, nsec3 := buildHierarchy(t), buildHierarchyWith(t, &signer.NSEC3Options{})
	for _, m := range containModes {
		for _, tc := range []struct {
			h    *hierarchy
			q    question
			want int
		}{
			// The DNSKEYs of three zones, two DS, and the answer.
			{nsec, question{"www.example.test.", types.TypeA}, 6},
			// The CNAME, and the A record of the target.
			{nsec, question{"alias.example.test.", types.TypeA}, 7},
			// The SOA and two NSEC for the answer.
			{nsec, question{"nope.example.test.", types.TypeA}, 8},
			// The SOA and three NSEC3.
			{nsec3, question{"nope.example.test.", types.TypeA}, 9},
			// An NSEC beside the answer.
			{nsec, question{"x.wild.example.test.", types.TypeA}, 7},
		} {
			h := tc.h
			remembered := dnssec.NewVerifiedSignatures()
			for range 2 {
				// A new Verifier each time: what is remembered is not in it.
				v := hashLimitVerifier(t, h, nil, m.mode, verifier.WithVerifiedSignatures(remembered))
				resultText(t, v, tc.q)
				if remembered.Len() != tc.want {
					t.Errorf("%s, %s: %d remembered, want %d", m.name, tc.q.name, remembered.Len(), tc.want)
				}
			}
			// Another name of the zone has one signature of its own, and that
			// of its NSEC3 when its DS is asked for.
			want := tc.want + 1
			if h == nsec3 && m.mode == verifier.CutByLabel {
				want++
			}
			resultText(t, hashLimitVerifier(t, h, nil, m.mode, verifier.WithVerifiedSignatures(remembered)), question{"ns1.example.test.", types.TypeA})
			if remembered.Len() != want {
				t.Errorf("%s, %s and another name: %d remembered, want %d", m.name, tc.q.name, remembered.Len(), want)
			}
		}
	}
}

// The validity window is that of the clock at each validation.
func TestVerifiedSignatures_ClockMoves(t *testing.T) {
	h := buildHierarchy(t)
	clock := now
	remembered := dnssec.NewVerifiedSignatures()
	v := hashLimitVerifier(t, h, nil, verifier.CutByLabel,
		verifier.WithClock(func() time.Time { return clock }), verifier.WithVerifiedSignatures(remembered))
	for _, step := range []struct {
		at   time.Time
		want verifier.Verdict
		code string
	}{
		{now, verifier.VerdictSecure, ""},
		{expiration.Add(time.Second), verifier.VerdictBogus, verifier.CodeSigExpired},
		{inception.Add(-time.Second), verifier.VerdictBogus, verifier.CodeSigNotYetValid},
		{expiration, verifier.VerdictSecure, ""},
	} {
		clock = step.at
		if res := validate(t, v, "www.example.test.", types.TypeA); res.Verdict != step.want || res.ReasonCode != step.code {
			t.Errorf("at %s: %s (%s), want %s (%s)", step.at, res.Verdict, res.ReasonCode, step.want, step.code)
		}
	}
}

// The DS and the trust anchor decide which keys count, with every signature
// by the other keys remembered.
func TestVerifiedSignatures_KeysAreMatchedEachTime(t *testing.T) {
	h := buildHierarchy(t)
	q := question{"www.example.test.", types.TypeA}
	remembered := dnssec.NewVerifiedSignatures()
	_, tldKey := seededKey(t, "test.", "test-ksk")
	other := record(t, "example.test.", types.TypeDS, ds(t, fixedKey(t, "example.test.", outsiderSeed, signer.FlagsKSK)))
	otherDS := edits{{"example.test.", types.TypeDS}: replacing(other, signedBy(t, tldKey, "test.", other))}
	otherRoot := &hierarchy{root: h.root, tld: h.tld, leaf: h.leaf, rootKSK: fixedKey(t, ".", outsiderSeed, signer.FlagsKSK)}
	for _, m := range containModes {
		with := verifier.WithVerifiedSignatures(remembered)
		for range 2 {
			for _, tc := range []struct {
				name string
				v    *verifier.Verifier
				want verifier.Verdict
				code string
			}{
				{"honest", hashLimitVerifier(t, h, nil, m.mode, with), verifier.VerdictSecure, ""},
				{"a DS of another key", hashLimitVerifier(t, h, otherDS, m.mode, with), verifier.VerdictBogus, verifier.CodeDSMismatch},
				{"another trust anchor", hashLimitVerifier(t, otherRoot, nil, m.mode, with), verifier.VerdictBogus, verifier.CodeTrustAnchorMismatch},
			} {
				if res := validate(t, tc.v, q.name, q.qtype); res.Verdict != tc.want || res.ReasonCode != tc.code {
					t.Errorf("%s, %s: %s (%s), want %s (%s)", m.name, tc.name, res.Verdict, res.ReasonCode, tc.want, tc.code)
				}
			}
		}
	}
}

// A signature by a child zone's key over a name in the parent is sound, but
// not one the child can make (UF-020). It stays rejected with the signatures
// of the child remembered.
func TestVerifiedSignatures_SignerContainment(t *testing.T) {
	c := buildContainment(t)
	w := wildcardProof{rootKSK: c.rootKSK}
	for _, m := range containModes {
		remembered := dnssec.NewVerifiedSignatures()
		for _, attack := range []struct {
			q      question
			labels uint8
		}{
			{question{"n.p.test.", types.TypeA}, 2}, {question{"real.p.test.", types.TypeA}, 2}, {question{"n.a.p.test.", types.TypeA}, 1},
		} {
			forged := forgedRRset(t, c, attack.q.name, attack.q.qtype, attack.labels)
			r := injecting{a: c.auth, qname: attack.q.name, qtype: attack.q.qtype, extra: forged, withChildKey: true}
			want := resultText(t, w.verifier(t, r, m.mode), attack.q)
			for range 2 {
				with := verifier.WithVerifiedSignatures(remembered)
				if res := validate(t, w.verifier(t, c.auth, m.mode, with), "www.a.p.test.", types.TypeA); res.Verdict != verifier.VerdictSecure {
					t.Fatalf("the honest answer: %s", res.Verdict)
				}
				v := w.verifier(t, r, m.mode, with)
				if res := validate(t, v, attack.q.name, attack.q.qtype); res.Verdict != verifier.VerdictBogus {
					t.Errorf("%s, %s: %s, want bogus", m.name, attack.q.name, res.Verdict)
				}
				if got := resultText(t, v, attack.q); got != want {
					t.Errorf("%s, %s, with the signatures remembered:\n%s\nwithout:\n%s", m.name, attack.q.name, got, want)
				}
			}
		}
	}
}

// goodSigs returns n RRSIGs by the leaf's ZSK over the A record of www, each
// with a signature of its own that verifies.
func goodSigs(t *testing.T, h *hierarchy, n int) []*zone.ResourceRecord {
	t.Helper()
	rr, err := h.leafKeys[1].DNSKEYRecord(3600)
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256([]byte("example-zsk"))
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	key := rr.Handler().(*dnssec.DNSKey)
	key.SetPrivateKey(priv)
	a := record(t, "www.example.test.", types.TypeA, "192.0.2.10")
	out := make([]*zone.ResourceRecord, n)
	for i := range out {
		out[i] = signedBy(t, key, "example.test.", a)
	}
	return out
}

// A signature remembered counts as one that is computed. Otherwise the
// verdict near the limit would depend on what was validated before.
func TestVerifiedSignatures_CountTowardTheLimit(t *testing.T) {
	const own = 9 // the checks made without the signatures added
	h := buildHierarchy(t)
	q := question{"www.example.test.", types.TypeA}
	good := goodSigs(t, h, maxSigChecks-own+1)
	for _, m := range containModes {
		remembered := dnssec.NewVerifiedSignatures()
		run := func(added int, opts ...verifier.Option) {
			t.Helper()
			res := validate(t, hashLimitVerifier(t, h, edits{q: adding(good[:added]...)}, m.mode, opts...), q.name, q.qtype)
			if own+added > maxSigChecks {
				checkBeyondLimit(t, res)
			} else if res.Verdict != verifier.VerdictSecure {
				t.Errorf("%s, %d signatures added: %s (%s), want secure", m.name, added, res.Verdict, res.ReasonCode)
			}
		}
		most := maxSigChecks - own
		run(most)
		run(most + 1)
		with := verifier.WithVerifiedSignatures(remembered)
		for range 2 {
			run(most, with)
			run(most+1, with)
		}
		if want := 6 + most; remembered.Len() != want {
			t.Errorf("%s: %d remembered, want %d", m.name, remembered.Len(), want)
		}
	}
}

func TestVerifiedSignatures_ConcurrentValidations(t *testing.T) {
	h := buildHierarchy(t)
	questions := rememberedQuestions()
	want := map[question]string{}
	for _, q := range questions {
		want[q] = resultText(t, hashLimitVerifier(t, h, nil, verifier.CutByLabel), q)
	}
	remembered := dnssec.NewVerifiedSignatures()
	var wg sync.WaitGroup
	for g := range 8 {
		v := hashLimitVerifier(t, h, nil, verifier.CutByLabel, verifier.WithVerifiedSignatures(remembered))
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range questions {
				q := questions[(i+g)%len(questions)]
				if got := resultText(t, v, q); got != want[q] {
					t.Errorf("%s %s:\n%s\nwant:\n%s", q.name, types.RRTypeName(q.qtype), got, want[q])
				}
			}
		}()
	}
	wg.Wait()
}

func TestVerifiedSignatures_NilIsNotSet(t *testing.T) {
	h := buildHierarchy(t)
	q := question{"www.example.test.", types.TypeA}
	want := resultText(t, hashLimitVerifier(t, h, nil, verifier.CutByLabel), q)
	if got := resultText(t, hashLimitVerifier(t, h, nil, verifier.CutByLabel, verifier.WithVerifiedSignatures(nil)), q); got != want {
		t.Errorf("with nil:\n%s\nwithout the option:\n%s", got, want)
	}
}
