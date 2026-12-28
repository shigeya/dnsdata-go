package memory_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/resolver"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

// aliasLeafText is example.test. with a wildcard CNAME and a DNAME. It
// is kept apart from leafText so the shared vectors in testdata/signed
// stay unchanged.
const aliasLeafText = `$ORIGIN example.test.
$TTL 3600
@        SOA   ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300
@        NS    ns1.example.test.
ns1      A     192.0.2.1
www      A     192.0.2.10
www      TXT   "hello"
*.wc     CNAME www.example.test.
old      DNAME new.example.test.
www.new  TXT   "moved"
`

func aliasLeaf(t *testing.T, h *hierarchy) *zone.Zone {
	t.Helper()
	return sign(t, readZone(t, aliasLeafText), "example.test.", h.leafKeys, inception, expiration)
}

func queryAliasLeaf(t *testing.T, h *hierarchy, qname string, qtype uint16) []*zone.ResourceRecord {
	t.Helper()
	resp, err := newAuthority(t, h, aliasLeaf(t, h)).Query(context.Background(), qname, qtype)
	if err != nil {
		t.Fatal(err)
	}
	if resp.RCode != 0 {
		t.Fatalf("RCode = %d, want NOERROR", resp.RCode)
	}
	return resp.Records
}

func findRR(records []*zone.ResourceRecord, owner string, rrtype uint16) *zone.ResourceRecord {
	for _, rr := range records {
		if rr.Label == owner && rr.Type == rrtype {
			return rr
		}
	}
	return nil
}

// RFC 4592 §3.3.3: a wildcard CNAME is synthesised for a query of any
// type, not only CNAME.
func TestAuthority_WildcardCNAMEForOtherTypes(t *testing.T) {
	h := buildHierarchy(t)
	records := queryAliasLeaf(t, h, "x.sub.wc.example.test.", types.TypeTXT)
	cname := findRR(records, "x.sub.wc.example.test.", types.TypeCNAME)
	if cname == nil || cname.Value != "www.example.test." {
		t.Fatalf("no synthesised CNAME at the query name: %v", records)
	}
	if findRR(records, "*.wc.example.test.", types.TypeNSEC) == nil {
		t.Errorf("no NSEC proving the next closer name: %v", records)
	}
}

// RFC 6672 §5.3.1: a DNAME answer carries the CNAME synthesised from it,
// owned by the query name, unsigned, with the DNAME's TTL.
func TestAuthority_DNAMECarriesSynthesisedCNAME(t *testing.T) {
	h := buildHierarchy(t)
	records := queryAliasLeaf(t, h, "www.old.example.test.", types.TypeTXT)
	if findRR(records, "old.example.test.", types.TypeDNAME) == nil {
		t.Fatalf("no DNAME: %v", records)
	}
	cname := findRR(records, "www.old.example.test.", types.TypeCNAME)
	if cname == nil || cname.Value != "www.new.example.test." || cname.TTL != 3600 {
		t.Fatalf("synthesised CNAME = %+v, want www.old → www.new with TTL 3600", cname)
	}
	for _, rr := range records {
		if rr.Type == types.TypeRRSIG && rr.Label == "www.old.example.test." {
			t.Errorf("synthesised CNAME is signed: %v", rr)
		}
	}
}

func TestHierarchy_AliasVerdicts(t *testing.T) {
	h := buildHierarchy(t)
	v := newVerifier(t, h, newAuthority(t, h, aliasLeaf(t, h)), now)
	cases := []struct {
		name, qname, aliasType, from, target string
		// wildcard is the alias hop's Wildcard.Source, "" for none.
		wildcard string
	}{
		{"wildcard CNAME for another type", "x.sub.wc.example.test.", "cname", "x.sub.wc.example.test.", "www.example.test.",
			"*.wc.example.test."},
		{"DNAME with the synthesised CNAME", "www.old.example.test.", "dname", "old.example.test.", "www.new.example.test.", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := validate(t, v, tc.qname, types.TypeTXT)
			if res.Verdict != verifier.VerdictSecure {
				t.Fatalf("Verdict = %v (bogus %q at %q), want Secure", res.Verdict, res.BogusReason, res.BogusAt)
			}
			if len(res.Aliases) != 1 {
				t.Fatalf("Aliases = %+v, want one hop", res.Aliases)
			}
			if a := res.Aliases[0]; a.Type != tc.aliasType || a.From != tc.from || a.Target != tc.target {
				t.Errorf("alias = %+v, want %s %s → %s", a, tc.aliasType, tc.from, tc.target)
			}
			checkAliasWildcard(t, res.Aliases[0], tc.wildcard)
			if res.Wildcard != nil {
				t.Errorf("Result.Wildcard = %+v, want nil: the terminal answer is not synthesised", res.Wildcard)
			}
		})
	}
}

// checkAliasWildcard checks an alias hop's wildcard mark: source "" means
// the hop's record was not synthesised from a wildcard.
func checkAliasWildcard(t *testing.T, a verifier.AliasStep, source string) {
	t.Helper()
	if source == "" {
		if a.Wildcard != nil {
			t.Errorf("alias Wildcard = %+v, want nil", a.Wildcard)
		}
		return
	}
	if a.Wildcard == nil {
		t.Fatalf("alias Wildcard = nil, want source %s", source)
	}
	if a.Wildcard.Source != source || a.Wildcard.ProofReason == "" {
		t.Errorf("alias Wildcard = %+v, want source %s with a proof", a.Wildcard, source)
	}
}

// RFC 4035 §5.3.4 applies to an alias record as to a terminal answer: a
// CNAME synthesised from a wildcard without the proof that the next
// closer name does not exist could be a replayed wildcard, so the hop is
// Bogus.
func TestHierarchy_WildcardAliasWithoutProof(t *testing.T) {
	h := buildHierarchy(t)
	v := newVerifier(t, h, newAuthority(t, h, withoutNSEC(t, aliasLeaf(t, h))), now)
	res := validate(t, v, "x.sub.wc.example.test.", types.TypeTXT)
	if res.Verdict != verifier.VerdictBogus || res.ReasonCode != verifier.CodeWildcardProofMissing {
		t.Fatalf("verdict %v (%q, %q), want Bogus with %s", res.Verdict, res.ReasonCode, res.BogusReason,
			verifier.CodeWildcardProofMissing)
	}
	if len(res.Aliases) != 0 {
		t.Errorf("Aliases = %+v, want none: the unproven hop is not followed", res.Aliases)
	}
}

// withoutNSEC is z without its NSEC records and their signatures.
func withoutNSEC(t *testing.T, z *zone.Zone) *zone.Zone {
	t.Helper()
	text, err := z.PrintCanonical(0)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) >= 5 && (f[3] == "NSEC" || (f[3] == "RRSIG" && f[4] == "NSEC")) {
			continue
		}
		kept = append(kept, line)
	}
	return readZone(t, strings.Join(kept, "\n")+"\n")
}

// UF-011: each evidence list holds a record once, though the walk sees
// some records twice: again after an alias hop (each hop walks from the
// root), and in two answers that carry the same NSEC3 (the denials of
// DS at wild.example.test. and x.wild.example.test.).
func TestHierarchy_EvidenceHoldsEachRecordOnce(t *testing.T) {
	h := buildHierarchy(t)
	aliases := newVerifier(t, h, newAuthority(t, h, aliasLeaf(t, h)), now)
	n3 := buildHierarchyWith(t, &signer.NSEC3Options{})
	nsec3 := newVerifier(t, n3, newAuthority(t, n3, n3.leaf), now)
	cases := []struct {
		name  string
		v     *verifier.Verifier
		qname string
		qtype uint16
	}{
		{"after a wildcard CNAME hop", aliases, "x.sub.wc.example.test.", types.TypeTXT},
		{"after a DNAME hop", aliases, "www.old.example.test.", types.TypeTXT},
		{"one NSEC3 in two denials", nsec3, "x.wild.example.test.", types.TypeA},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := validate(t, tc.v, tc.qname, tc.qtype).Evidence
			if got := len(ev.DNSKEYs["example.test."]); got != 2 {
				t.Errorf("DNSKEYs[example.test.] has %d values, want the 2 keys", got)
			}
			for part, lists := range map[string]map[string][]string{"dnskeys": ev.DNSKEYs, "dses": ev.DSes, "rrsigs": ev.RRSIGs} {
				for key, values := range lists {
					if unique := slices.Compact(slices.Sorted(slices.Values(values))); len(unique) != len(values) {
						t.Errorf("%s[%s] has %d values, %d distinct", part, key, len(values), len(unique))
					}
				}
			}
		})
	}
}

// UF-040: the JSON of the evidence has all three members, {} for one that
// holds nothing, as in dnsdata-js.
func TestHierarchy_EvidenceJSONHasEveryMember(t *testing.T) {
	h := buildHierarchy(t)
	signed := newVerifier(t, h, newAuthority(t, h, h.leaf), now)
	unanswered, err := verifier.NewVerifier(verifier.WithResolver(verifier.ResolverFunc(
		func(context.Context, string, uint16) (resolver.Response, error) { return resolver.Response{}, nil })))
	if err != nil {
		t.Fatal(err)
	}
	for what, tc := range map[string]struct {
		v     *verifier.Verifier
		empty []string
	}{
		"the root has no DS": {signed, []string{"dses"}},
		"no records":         {unanswered, []string{"dnskeys", "dses", "rrsigs"}},
	} {
		res, err := tc.v.Validate(context.Background(), ".", types.TypeSOA)
		if res == nil {
			t.Fatalf("%s: no Result: %v", what, err)
		}
		text, err := json.Marshal(res.Evidence)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]map[string][]string
		if err := json.Unmarshal(text, &got); err != nil {
			t.Fatal(err)
		}
		if len(got) != 3 {
			t.Errorf("%s: %s, want dnskeys, dses and rrsigs", what, text)
		}
		for _, member := range tc.empty {
			if got[member] == nil || len(got[member]) != 0 {
				t.Errorf("%s: %s is not {} in %s", what, member, text)
			}
		}
	}
}

// UF-012: an RRSIG in the evidence is keyed by its owner and the type
// it covers, not by the type of the query whose answer carried it, so
// the signatures of one RRset share a key whatever the query was.
func TestHierarchy_EvidenceRRSIGKeyNamesTheCoveredType(t *testing.T) {
	h := buildHierarchy(t)
	base := newVerifier(t, h, newAuthority(t, h, h.leaf), now)
	n3 := buildHierarchyWith(t, &signer.NSEC3Options{})
	nsec3 := newVerifier(t, n3, newAuthority(t, n3, n3.leaf), now)
	cases := []struct {
		name    string
		v       *verifier.Verifier
		qname   string
		qtype   uint16
		wantKey string
	}{
		{"a CNAME answer", base, "alias.example.test.", types.TypeA, "alias.example.test./CNAME"},
		{"NODATA proven by NSEC", base, "www.example.test.", types.TypeMX, "www.example.test./NSEC"},
		{"no DS at a non-cut name", base, "www.example.test.", types.TypeA, "www.example.test./NSEC"},
		{"NXDOMAIN proven by NSEC3", nsec3, "nope.example.test.", types.TypeA, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rrsigs := validate(t, tc.v, tc.qname, tc.qtype).Evidence.RRSIGs
			if tc.wantKey != "" && len(rrsigs[tc.wantKey]) == 0 {
				t.Errorf("no RRSIGs under %q; keys %v", tc.wantKey, slices.Sorted(maps.Keys(rrsigs)))
			}
			for key, values := range rrsigs {
				for _, value := range values {
					owner, covered, _ := strings.Cut(key, "/")
					if want := strings.Fields(value)[0]; covered != want || owner == "" {
						t.Errorf("RRSIG %q under key %q, want the key to name %s", value, key, want)
					}
				}
			}
		})
	}
}

// A name below a DNAME cannot be a zone cut (RFC 6672 §2.4), so the
// walker must not prove "no DS" for it from an opt-out NSEC3 that
// happens to cover its hash; that NSEC3 arrived as the denial for the
// DNAME owner itself. The DNAME hop is followed, and the target, which
// does not exist, is denied under opt-out: Insecure at the target, as
// for an explicit CNAME. The zone has few names, so that each NSEC3
// covers a wide range, and many names are tried, because whether the
// NSEC3 covers a name's hash depends on the name.
func TestHierarchy_DNAMEUnderOptOut(t *testing.T) {
	const sparseLeafText = `$ORIGIN example.test.
$TTL 3600
@        SOA   ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300
@        NS    ns1.example.test.
ns1      A     192.0.2.1
old      DNAME new.example.test.
www.new  TXT   "moved"
`
	optOut := &signer.NSEC3Options{OptOut: true}
	h := buildHierarchyWith(t, optOut)
	leaf := signWith(t, readZone(t, sparseLeafText), "example.test.", h.leafKeys,
		signer.Options{Inception: inception, Expiration: expiration, NSEC3: optOut})
	v := newVerifier(t, h, newAuthority(t, h, leaf), now)
	for i := range 32 {
		qname := fmt.Sprintf("n%d.old.example.test.", i)
		target := fmt.Sprintf("n%d.new.example.test.", i)
		t.Run(qname, func(t *testing.T) {
			res := validate(t, v, qname, types.TypeTXT)
			if len(res.Aliases) != 1 || res.Aliases[0].Type != "dname" || res.Aliases[0].Target != target {
				t.Fatalf("Aliases = %+v (verdict %v, insecure %q at %q), want the DNAME hop to %s",
					res.Aliases, res.Verdict, res.InsecureReason, res.InsecureAt, target)
			}
			if res.Verdict != verifier.VerdictInsecure || res.InsecureAt != target {
				t.Errorf("verdict %v at %q, want Insecure at %s", res.Verdict, res.InsecureAt, target)
			}
		})
	}
}
