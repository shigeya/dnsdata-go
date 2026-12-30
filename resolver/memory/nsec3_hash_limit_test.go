package memory_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

// maxHashes is the largest number of NSEC3 hashes one validation computes.
const maxHashes = 3000

// unsignedNSEC3s returns n NSEC3 records of zone without RRSIGs, each with
// a salt of its own, so that every name tested against them costs n hashes.
func unsignedNSEC3s(t *testing.T, zoneName string, n int) []*zone.ResourceRecord {
	t.Helper()
	out := make([]*zone.ResourceRecord, n)
	for i := range out {
		out[i] = record(t, fmt.Sprintf("%032d.%s", i, zoneName), types.TypeNSEC3,
			fmt.Sprintf("1 0 0 %08x %032d A", i, 0))
	}
	return out
}

// prepending returns an edit that puts extra before the answer's records.
func prepending(extra []*zone.ResourceRecord) func([]*zone.ResourceRecord, int) []*zone.ResourceRecord {
	return func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord { return joined(extra, records) }
}

func hashLimitVerifier(t *testing.T, h *hierarchy, e edits, mode verifier.CutDiscovery, opts ...verifier.Option) *verifier.Verifier {
	t.Helper()
	return wildcardProof{rootKSK: h.rootKSK}.verifier(t, edited{newAuthority(t, h, h.leaf), e, map[question]int{}}, mode, opts...)
}

// Up to the limit the records added change nothing. One more, and the
// NSEC3s prove nothing: what needs a denial is not Secure and not Insecure.
// The counts are those of every sibling implementation.
func TestNSEC3HashLimit(t *testing.T) {
	const (
		byLabel  = verifier.CutByLabel
		bySigner = verifier.CutBySigner
	)
	h := buildHierarchyWith(t, &signer.NSEC3Options{})
	for _, tc := range []struct {
		name   string
		mode   verifier.CutDiscovery
		qname  string
		qtype  uint16
		at     question // the answer the records are added to
		zone   string
		most   int // the most records that stay within the limit
		within verifier.Verdict
		beyond verifier.Verdict
	}{
		// nope, example.test. and *.example.test.
		{"name does not exist", byLabel, "nope.example.test.", types.TypeA,
			question{"nope.example.test.", types.TypeA}, "example.test.", maxHashes/3 - 1,
			verifier.VerdictSecureNXDomain, verifier.VerdictIndeterminate},
		{"name does not exist, by signer", bySigner, "nope.example.test.", types.TypeA,
			question{"nope.example.test.", types.TypeA}, "example.test.", maxHashes/3 - 1,
			verifier.VerdictSecureNXDomain, verifier.VerdictIndeterminate},
		// www
		{"type does not exist", byLabel, "www.example.test.", types.TypeMX,
			question{"www.example.test.", types.TypeMX}, "example.test.", maxHashes - 1,
			verifier.VerdictSecureNoData, verifier.VerdictIndeterminate},
		{"type does not exist, by signer", bySigner, "www.example.test.", types.TypeMX,
			question{"www.example.test.", types.TypeMX}, "example.test.", maxHashes - 1,
			verifier.VerdictSecureNoData, verifier.VerdictIndeterminate},
		// x.wild, and wild with the zone's own parameters only
		{"wildcard expansion", byLabel, "x.wild.example.test.", types.TypeA,
			question{"x.wild.example.test.", types.TypeA}, "example.test.", maxHashes - 2,
			verifier.VerdictSecure, verifier.VerdictBogus},
		// x.wild, wild, example.test., test. and the root: the answer has
		// no NSEC3 that matches the closest encloser
		{"wildcard expansion, by signer", bySigner, "x.wild.example.test.", types.TypeA,
			question{"x.wild.example.test.", types.TypeA}, "example.test.", maxHashes/5 - 1,
			verifier.VerdictSecure, verifier.VerdictBogus},
		// insecure
		{"unsigned delegation", byLabel, "www.insecure.test.", types.TypeA,
			question{"insecure.test.", types.TypeDS}, "test.", maxHashes - 1,
			verifier.VerdictInsecure, verifier.VerdictIndeterminate},
		// alias, example.test., test. and the root with those added only,
		// then www of the next hop with the zone's own parameters
		{"after an alias", byLabel, "alias.example.test.", types.TypeMX,
			question{"alias.example.test.", types.TypeDS}, "example.test.", (maxHashes - 1) / 4,
			verifier.VerdictSecureNoData, verifier.VerdictIndeterminate},
		{"positive answer", byLabel, "www.example.test.", types.TypeA,
			question{"www.example.test.", types.TypeDS}, "example.test.", maxHashes - 1,
			verifier.VerdictSecure, verifier.VerdictSecure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, step := range []struct {
				added int
				want  verifier.Verdict
			}{{tc.most, tc.within}, {tc.most + 1, tc.beyond}} {
				e := edits{tc.at: prepending(unsignedNSEC3s(t, tc.zone, step.added))}
				v := hashLimitVerifier(t, h, e, tc.mode)
				if res := validate(t, v, tc.qname, tc.qtype); res.Verdict != step.want {
					t.Errorf("%d records added: Verdict = %v (%s), want %v", step.added, res.Verdict, res.ReasonCode, step.want)
				}
				// The next validation starts from zero.
				if res := validate(t, v, "ns1.example.test.", types.TypeMX); res.Verdict != verifier.VerdictSecureNoData {
					t.Errorf("%d records added: the next Verdict = %v, want SecureNoData", step.added, res.Verdict)
				}
			}
		})
	}
}

// An Opt-Out NSEC3 that verified before the limit was reached does not make
// the answer Insecure: one without the flag may be among those not tested.
func TestNSEC3HashLimit_OptOutFoundFirst(t *testing.T) {
	h := buildHierarchyWith(t, &signer.NSEC3Options{OptOut: true})
	const qname = "x.wild.example.test."
	for _, tc := range []struct {
		added int
		want  verifier.Verdict
	}{{maxHashes - 1, verifier.VerdictInsecure}, {maxHashes, verifier.VerdictBogus}} {
		v := hashLimitVerifier(t, h, edits{
			{"wild.example.test.", types.TypeDS}: replacing(),
			{qname, types.TypeDS}:                replacing(),
			{qname, types.TypeA}:                 adding(unsignedNSEC3s(t, "example.test.", tc.added)...),
		}, verifier.CutByLabel)
		if res := validate(t, v, qname, types.TypeA); res.Verdict != tc.want {
			t.Errorf("%d records added: Verdict = %v (%s), want %v", tc.added, res.Verdict, res.ReasonCode, tc.want)
		}
	}
}

// longestName returns a name of the most labels a name can have in
// example.test., with branch as the one above the zone's apex.
func longestName(branch string) string {
	labels := (255 - len("\x07example\x04test\x00") - len(branch+".")) / len("\x01a")
	return strings.Repeat("a.", labels) + branch + ".example.test."
}

// Aliases up to the limit of hops, each at a name of the most labels and
// none sharing an ancestor below the apex, are the most a signed zone can
// ask for: the hashes and the signature checks stay within their limits.
func TestNSEC3HashLimit_LongestNamesAndAliases(t *testing.T) {
	t.Run("NSEC3", func(t *testing.T) { checkLongestNamesAndAliases(t, &signer.NSEC3Options{}) })
	t.Run("NSEC", func(t *testing.T) { checkLongestNamesAndAliases(t, nil) })
}

func checkLongestNamesAndAliases(t *testing.T, nsec3 *signer.NSEC3Options) {
	t.Helper()
	h := buildHierarchyWith(t, nsec3)
	var text strings.Builder
	text.WriteString(leafText)
	branches := strings.Split("bcdefghijkl", "")
	for i := range verifier.MaxAliasHops {
		fmt.Fprintf(&text, "%s CNAME %s\n", longestName(branches[i]), longestName(branches[i+1]))
	}
	leaf := signWith(t, readZone(t, text.String()), "example.test.", h.leafKeys,
		signer.Options{Inception: inception, Expiration: expiration, NSEC3: nsec3})
	res := validate(t, newVerifier(t, h, newAuthority(t, h, leaf), now), longestName(branches[0]), types.TypeA)
	if res.Verdict != verifier.VerdictSecureNXDomain || len(res.Aliases) != verifier.MaxAliasHops {
		t.Errorf("Verdict = %v (%s) after %d aliases, want SecureNXDomain after %d",
			res.Verdict, res.ReasonCode, len(res.Aliases), verifier.MaxAliasHops)
	}
}
