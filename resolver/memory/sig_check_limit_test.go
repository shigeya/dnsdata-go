package memory_test

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

// maxSigChecks is the largest number of signature checks of one validation.
const maxSigChecks = 3000

// sigFieldSignature is the index of the signature in an RRSIG's value.
const sigFieldSignature = 8

// withBadSigs returns an edit that puts n RRSIGs before the answer's
// records: copies of its first one over type covered, each with a signature
// of its own that does not verify.
func withBadSigs(t *testing.T, covered uint16, n int) func([]*zone.ResourceRecord, int) []*zone.ResourceRecord {
	return func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
		for _, rr := range ofType(records, types.TypeRRSIG) {
			if !strings.HasPrefix(rr.Value, types.RRTypeName(covered)+" ") {
				continue
			}
			bad := make([]*zone.ResourceRecord, n)
			for i := range bad {
				signature := make([]byte, 64)
				signature[0], signature[32] = 1, 1
				binary.BigEndian.PutUint32(signature[4:], uint32(i))
				bad[i] = brokenSig(rr, map[int]string{sigFieldSignature: base64.StdEncoding.EncodeToString(signature)})
			}
			return joined(bad, records)
		}
		t.Errorf("no RRSIG over %s to copy", types.RRTypeName(covered))
		return records
	}
}

func checkBeyondLimit(t *testing.T, res *verifier.Result) {
	t.Helper()
	if res.Verdict != verifier.VerdictBogus || res.ReasonCode != verifier.CodeSigCheckLimit || !errors.Is(res.Err(), verifier.ErrBogus) {
		t.Errorf("beyond the limit: Verdict = %v (%s), %v, want Bogus (%s)", res.Verdict, res.ReasonCode, res.Err(), verifier.CodeSigCheckLimit)
	}
	if res.BogusAt == "" || res.Answer != nil || res.NegativeSOA != nil || res.Wildcard != nil || res.NegativeReason != "" ||
		res.InsecureAt != "" || res.InsecureReason != "" {
		t.Errorf("beyond the limit: more than the failure is reported: %+v", res)
	}
}

// Up to the limit the signatures added change nothing. One more, and the
// verdict is Bogus, wherever they are, and also where the answers without
// them are Insecure. The counts are those of every sibling implementation.
func TestSigCheckLimit(t *testing.T) {
	const (
		byLabel  = verifier.CutByLabel
		bySigner = verifier.CutBySigner
	)
	h := buildHierarchy(t)
	// The signatures remembered are those of all the rows before.
	none := verifier.WithVerifiedSignatures(nil)
	remembered := verifier.WithVerifiedSignatures(dnssec.NewVerifiedSignatures())
	for _, tc := range []struct {
		name    string
		mode    verifier.CutDiscovery
		qname   string
		qtype   uint16
		at      question // the answer the signatures are added to
		covered uint16
		own     int // the checks made without them
		within  verifier.Verdict
	}{
		// Of each zone: its DNSKEY against the DS or the trust anchor, the
		// RRSIG over the DNSKEYs, and over the DS below the root.
		{"answer", byLabel, "www.example.test.", types.TypeA,
			question{"www.example.test.", types.TypeA}, types.TypeA, 9, verifier.VerdictSecure},
		{"answer, by signer", bySigner, "www.example.test.", types.TypeA,
			question{"www.example.test.", types.TypeA}, types.TypeA, 9, verifier.VerdictSecure},
		{"DS", byLabel, "www.example.test.", types.TypeA,
			question{"example.test.", types.TypeDS}, types.TypeDS, 9, verifier.VerdictSecure},
		{"DNSKEY", byLabel, "www.example.test.", types.TypeA,
			question{"example.test.", types.TypeDNSKEY}, types.TypeDNSKEY, 9, verifier.VerdictSecure},
		{"root DNSKEY", byLabel, "www.example.test.", types.TypeA,
			question{".", types.TypeDNSKEY}, types.TypeDNSKEY, 9, verifier.VerdictSecure},
		{"denial", byLabel, "nope.example.test.", types.TypeA,
			question{"nope.example.test.", types.TypeA}, types.TypeNSEC, 11, verifier.VerdictSecureNXDomain},
		{"denial, by signer", bySigner, "nope.example.test.", types.TypeA,
			question{"nope.example.test.", types.TypeA}, types.TypeNSEC, 11, verifier.VerdictSecureNXDomain},
		{"SOA of a denial", byLabel, "nope.example.test.", types.TypeA,
			question{"nope.example.test.", types.TypeA}, types.TypeSOA, 11, verifier.VerdictSecureNXDomain},
		{"wildcard expansion", byLabel, "x.wild.example.test.", types.TypeA,
			question{"x.wild.example.test.", types.TypeA}, types.TypeA, 10, verifier.VerdictSecure},
		{"unsigned delegation", byLabel, "www.insecure.test.", types.TypeA,
			question{"insecure.test.", types.TypeDS}, types.TypeNSEC, 6, verifier.VerdictInsecure},
		// The second walk from the root does not repeat the checks of the
		// first.
		{"after an alias", byLabel, "alias.example.test.", types.TypeA,
			question{"www.example.test.", types.TypeA}, types.TypeA, 13, verifier.VerdictSecure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i, opt := range []verifier.Option{none, remembered, none, remembered} {
				added := maxSigChecks - tc.own + i/2
				v := hashLimitVerifier(t, h, edits{tc.at: withBadSigs(t, tc.covered, added)}, tc.mode, opt)
				res := validate(t, v, tc.qname, tc.qtype)
				if tc.own+added > maxSigChecks {
					checkBeyondLimit(t, res)
				} else if res.Verdict != tc.within {
					t.Errorf("%d signatures added: Verdict = %v (%s), want %v", added, res.Verdict, res.ReasonCode, tc.within)
				}
				// The next validation starts from zero.
				if tc.at.name != "www.example.test." {
					continue
				}
				if res := validate(t, v, "ns1.example.test.", types.TypeA); res.Verdict != verifier.VerdictSecure {
					t.Errorf("%d signatures added: the next Verdict = %v, want Secure", added, res.Verdict)
				}
			}
		})
	}
}

// sameTagKeys returns the DNSKEY records of n keys with the key tag of key,
// whose octets they have in another order: the tag is a sum of 16-bit words.
func sameTagKeys(t *testing.T, key *zone.ResourceRecord, n int) string {
	t.Helper()
	k := key.Handler().(*dnssec.DNSKey)
	var out strings.Builder
	for i := 0; i < len(k.KeyData); i += 2 {
		for j := i + 2; j < len(k.KeyData) && n > 0; j += 2 {
			data := append([]byte(nil), k.KeyData...)
			copy(data[i:], k.KeyData[j:j+2])
			copy(data[j:], k.KeyData[i:i+2])
			fmt.Fprintf(&out, "%s 3600 DNSKEY %d 3 %d %s\n", key.Label, k.Flags, k.Algorithm, base64.StdEncoding.EncodeToString(data))
			n--
		}
	}
	return out.String()
}

// Each key with the tag of a signature counts, so a zone that has many of
// them reaches the limit with few signatures.
func TestSigCheckLimit_KeysOfOneTag(t *testing.T) {
	const sameTag = 99
	h := buildHierarchy(t)
	zsk, err := h.leafKeys[1].DNSKEYRecord(3600)
	if err != nil {
		t.Fatal(err)
	}
	leaf := signWith(t, readZone(t, leafText+sameTagKeys(t, zsk, sameTag)), "example.test.", h.leafKeys,
		signer.Options{Inception: inception, Expiration: expiration})
	q := question{"www.example.test.", types.TypeA}
	// The rest of the walk is 8 checks, and each signature by the ZSK
	// sameTag + 1.
	most := (maxSigChecks-8)/(sameTag+1) - 1
	remembered := verifier.WithVerifiedSignatures(dnssec.NewVerifiedSignatures())
	for i, added := range []int{0, most, most + 1, 0, most, most + 1} {
		opt := verifier.WithVerifiedSignatures(nil)
		if i >= 3 {
			opt = remembered
		}
		v := wildcardProof{rootKSK: h.rootKSK}.verifier(t,
			edited{newAuthority(t, h, leaf), edits{q: withBadSigs(t, types.TypeA, added)}, map[question]int{}}, verifier.CutByLabel, opt)
		res := validate(t, v, q.name, q.qtype)
		if added > most {
			checkBeyondLimit(t, res)
		} else if res.Verdict != verifier.VerdictSecure {
			t.Errorf("%d signatures added: Verdict = %v (%s), want Secure", added, res.Verdict, res.ReasonCode)
		}
	}
}
