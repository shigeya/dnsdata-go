package memory_test

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/resolver/memory"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

// update regenerates testdata/signed. Signatures are ECDSA and differ on
// every run, so regenerate only when the hierarchy itself changes.
var update = flag.Bool("update", false, "regenerate testdata/signed")

// signedDir holds a signed hierarchy (fake root, test., example.test.)
// shared with dnsdata-js: the zones as canonical master files, the BIND
// private keys that signed them, the root trust anchors, and the
// expected verdicts.
var signedDir = filepath.Join("..", "..", "testdata", "signed")

var vectorZones = []struct{ apex, file string }{
	{".", "root.zone"},
	{"test.", "test.zone"},
	{"example.test.", "example.test.zone"},
}

type vectorCase struct {
	QName   string `json:"qname"`
	QType   uint16 `json:"qtype"`
	Clock   string `json:"clock"`
	Verdict string `json:"verdict"`
	// ReasonCode, when set, is the Result's reasonCode the case expects.
	ReasonCode string `json:"reasonCode,omitempty"`
	// Wildcard, when set, is the source of the Result's wildcard ("" for
	// no wildcard).
	Wildcard *string `json:"wildcard,omitempty"`
	// AliasWildcards, when set, lists the source of each alias hop's
	// wildcard, one per hop in order ("" for a hop with none).
	AliasWildcards []string `json:"aliasWildcards,omitempty"`
	// AliasTTLs, when set, lists the TTL of each alias hop in order.
	AliasTTLs []uint32 `json:"aliasTtls,omitempty"`
	// NegativeSOA, when set, is the Result's negativeSoa.
	NegativeSOA *verifier.NegativeSOA `json:"negativeSoa,omitempty"`
}

// exampleTestSOA is the negativeSoa of a negative answer from
// example.test.: SOA TTL 3600, MINIMUM 300.
var exampleTestSOA = &verifier.NegativeSOA{Zone: "example.test.", TTL: 3600, Minimum: 300, NegativeTTL: 300}

func ptr(s string) *string { return &s }

const clockNow = "2026-06-01T00:00:00Z"

var vectorCases = []vectorCase{
	{QName: "www.example.test.", QType: 1, Clock: clockNow, Verdict: "secure"},
	{QName: "key.example.test.", QType: 65400, Clock: clockNow, Verdict: "secure"},
	// UP-025: a secure negative answer carries the SOA it came with.
	{QName: "nope.example.test.", QType: 1, Clock: clockNow, Verdict: "secure-nxdomain", NegativeSOA: exampleTestSOA},
	{QName: "www.example.test.", QType: 15, Clock: clockNow, Verdict: "secure-nodata", NegativeSOA: exampleTestSOA},
	{QName: "wild.example.test.", QType: 1, Clock: clockNow, Verdict: "secure-nodata", NegativeSOA: exampleTestSOA},
	{QName: "x.wild.example.test.", QType: 1, Clock: clockNow, Verdict: "secure", Wildcard: ptr("*.wild.example.test.")},
	{QName: "alias.example.test.", QType: 1, Clock: clockNow, Verdict: "secure",
		Wildcard: ptr(""), AliasWildcards: []string{""}, AliasTTLs: []uint32{3600}},
	// UP-024: the CNAME is synthesised from a wildcard, the answer is not.
	{QName: "x.wc.example.test.", QType: 1, Clock: clockNow, Verdict: "secure",
		Wildcard: ptr(""), AliasWildcards: []string{"*.wc.example.test."}, AliasTTLs: []uint32{3600}},
	// Both the CNAME and the answer it leads to are synthesised.
	{QName: "x.wcw.example.test.", QType: 1, Clock: clockNow, Verdict: "secure",
		Wildcard: ptr("*.wild.example.test."), AliasWildcards: []string{"*.wcw.example.test."}, AliasTTLs: []uint32{3600}},
	// UF-019: the DS is proven absent by an NSEC, so no-ds (not opt-out).
	{QName: "www.insecure.test.", QType: 1, Clock: clockNow, Verdict: "insecure", ReasonCode: "no-ds"},
	{QName: "www.example.test.", QType: 1, Clock: "2036-06-01T00:00:00Z", Verdict: "bogus"},
	{QName: "www.example.test.", QType: 1, Clock: "2025-06-01T00:00:00Z", Verdict: "bogus"},
	// UF-010: a CNAME or DNAME to the root is an invalid target.
	{QName: "toroot.example.test.", QType: 1, Clock: clockNow, Verdict: "bogus", ReasonCode: "alias-target-invalid"},
	{QName: "x.dn.example.test.", QType: 1, Clock: clockNow, Verdict: "bogus", ReasonCode: "alias-target-invalid"},
}

const vectorDescription = "Signed hierarchy shared by dnsdata-go, dnsdata-js, and dnsdata-rs: a private root " +
	"(trust anchor in root-anchors.json), test., and example.test., signed with the BIND keys in keys/ for " +
	"2026-01-01..2036-01-01. Serve the three zone files from an in-memory authority, validate each " +
	"case at its clock, and expect the verdict and, where given, the reasonCode, the source of the " +
	"Result's wildcard (wildcard; \"\" for none) and the source of each alias hop's wildcard in order " +
	"(aliasWildcards; \"\" for none), the TTL of each alias hop in order (aliasTtls), and the Result's " +
	"negativeSoa (negativeSoa). Keep these files byte-identical in every repository."

func TestSignedVectors(t *testing.T) {
	if *update {
		writeVectors(t)
	}
	auth := loadVectorAuthority(t)
	anchors := loadVectorAnchors(t)
	for _, c := range loadVectorCases(t) {
		t.Run(c.QName+"/"+c.Clock, func(t *testing.T) {
			clock, err := time.Parse(time.RFC3339, c.Clock)
			if err != nil {
				t.Fatal(err)
			}
			v, err := verifier.NewVerifier(
				verifier.WithResolver(auth),
				verifier.WithTrustAnchors(anchors),
				verifier.WithClock(func() time.Time { return clock }),
			)
			if err != nil {
				t.Fatal(err)
			}
			res, err := v.Validate(context.Background(), c.QName, c.QType)
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict.String() != c.Verdict {
				t.Errorf("verdict %s, want %s (%s)", res.Verdict, c.Verdict, res.BogusReason)
			}
			if c.ReasonCode != "" && res.ReasonCode != c.ReasonCode {
				t.Errorf("reasonCode %q, want %q (%s)", res.ReasonCode, c.ReasonCode, res.BogusReason)
			}
			checkVectorWildcards(t, c, res)
			checkVectorTTLs(t, c, res)
		})
	}
}

// checkVectorWildcards compares the wildcard sources a case expects, when
// it gives them, with the Result's.
func checkVectorWildcards(t *testing.T, c vectorCase, res *verifier.Result) {
	t.Helper()
	if c.Wildcard != nil {
		if got := wildcardSource(res.Wildcard); got != *c.Wildcard {
			t.Errorf("wildcard %q, want %q", got, *c.Wildcard)
		}
	}
	if c.AliasWildcards == nil {
		return
	}
	got := make([]string, len(res.Aliases))
	for i, a := range res.Aliases {
		got[i] = wildcardSource(a.Wildcard)
	}
	if !slices.Equal(got, c.AliasWildcards) {
		t.Errorf("alias wildcards %q, want %q", got, c.AliasWildcards)
	}
}

// checkVectorTTLs compares the alias TTLs and the negativeSoa a case
// expects, when it gives them, with the Result's.
func checkVectorTTLs(t *testing.T, c vectorCase, res *verifier.Result) {
	t.Helper()
	if c.AliasTTLs != nil {
		got := make([]uint32, len(res.Aliases))
		for i, a := range res.Aliases {
			got[i] = a.TTL
		}
		if !slices.Equal(got, c.AliasTTLs) {
			t.Errorf("alias TTLs %v, want %v", got, c.AliasTTLs)
		}
	}
	if c.NegativeSOA != nil {
		if res.NegativeSOA == nil {
			t.Errorf("negativeSoa nil, want %+v", *c.NegativeSOA)
		} else if *res.NegativeSOA != *c.NegativeSOA {
			t.Errorf("negativeSoa %+v, want %+v", *res.NegativeSOA, *c.NegativeSOA)
		}
	}
}

func wildcardSource(w *verifier.WildcardInfo) string {
	if w == nil {
		return ""
	}
	return w.Source
}

func loadVectorAuthority(t *testing.T) *memory.Authority {
	t.Helper()
	var opts []memory.Option
	for _, vz := range vectorZones {
		text, err := os.ReadFile(filepath.Join(signedDir, vz.file))
		if err != nil {
			t.Fatal(err)
		}
		opts = append(opts, memory.WithZone(vz.apex, readZone(t, string(text))))
	}
	a, err := memory.New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func loadVectorAnchors(t *testing.T) *dnssec.RootAnchors {
	t.Helper()
	f, err := os.Open(filepath.Join(signedDir, "root-anchors.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	a, err := dnssec.ReadAnchors(f)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func loadVectorCases(t *testing.T) []vectorCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(signedDir, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []vectorCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Cases
}

// TestSignedVectorCasesMatchSource checks that cases.json is what
// -update would write from vectorCases, so the file can be edited by
// hand (without re-signing the zones) and still stay in step.
func TestSignedVectorCasesMatchSource(t *testing.T) {
	want, err := marshalVectorCases()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(signedDir, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("cases.json differs from vectorCases; want:\n%s", want)
	}
}

func marshalVectorCases() ([]byte, error) {
	cases, err := json.MarshalIndent(struct {
		Description string       `json:"description"`
		Cases       []vectorCase `json:"cases"`
	}{vectorDescription, vectorCases}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(cases, '\n'), nil
}

// writeVectors regenerates testdata/signed (only with -update).
func writeVectors(t *testing.T) {
	t.Helper()
	h := buildHierarchy(t)
	if err := os.MkdirAll(filepath.Join(signedDir, "keys"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i, z := range []*zone.Zone{h.root, h.tld, h.leaf} {
		text, err := z.PrintCanonical(0)
		if err != nil {
			t.Fatal(err)
		}
		writeVectorFile(t, vectorZones[i].file, []byte(text+"\n"))
	}
	for _, k := range hierarchyKeys {
		writeVectorFile(t, filepath.Join("keys", k.seed+".private"), []byte(bindPrivateText(k.seed)))
	}
	anchors, err := signer.RootAnchors(h.rootKSK)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := dnssec.WriteAnchors(&buf, anchors); err != nil {
		t.Fatal(err)
	}
	writeVectorFile(t, "root-anchors.json", buf.Bytes())
	cases, err := marshalVectorCases()
	if err != nil {
		t.Fatal(err)
	}
	writeVectorFile(t, "cases.json", cases)
}

func writeVectorFile(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(signedDir, name), data, 0o644); err != nil {
		t.Fatal(err)
	}
}
