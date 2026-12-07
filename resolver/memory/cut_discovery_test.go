package memory_test

import (
	"context"
	"encoding/json"
	"slices"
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

// UP-026: verifier.CutBySigner against the in-memory hierarchy.

// lookup is one query the verifier made.
type lookup struct {
	name  string
	qtype uint16
}

// recording counts the queries the verifier makes of the authority.
type recording struct {
	inner   verifier.Resolver
	lookups []lookup
}

func (r *recording) Query(ctx context.Context, name string, qtype uint16) (resolver.Response, error) {
	r.lookups = append(r.lookups, lookup{name, qtype})
	return r.inner.Query(ctx, name, qtype)
}

// dsNames returns the names whose DS was asked for, in order.
func (r *recording) dsNames() []string {
	var out []string
	for _, l := range r.lookups {
		if l.qtype == types.TypeDS {
			out = append(out, l.name)
		}
	}
	return out
}

// cutRun is one Validate with a recording resolver and the events.
type cutRun struct {
	res    *verifier.Result
	rec    *recording
	events []verifier.StepEvent
}

func runCuts(t *testing.T, h *hierarchy, a *memory.Authority, mode verifier.CutDiscovery, qname string, qtype uint16) cutRun {
	t.Helper()
	anchors, err := signer.RootAnchors(h.rootKSK)
	if err != nil {
		t.Fatal(err)
	}
	run := cutRun{rec: &recording{inner: a}}
	v, err := verifier.NewVerifier(
		verifier.WithResolver(run.rec),
		verifier.WithTrustAnchors(anchors),
		verifier.WithClock(func() time.Time { return now }),
		verifier.WithCutDiscovery(mode),
		verifier.WithStepHandler(func(e verifier.StepEvent) { run.events = append(run.events, e) }),
	)
	if err != nil {
		t.Fatal(err)
	}
	run.res = validate(t, v, qname, qtype)
	return run
}

// fallbacks returns the Detail of every cut-fallback event.
func (r cutRun) fallbacks() []string {
	var out []string
	for _, e := range r.events {
		if e.Kind == verifier.StepCutFallback {
			out = append(out, e.Detail)
		}
	}
	return out
}

// askedOnce reports a lookup made more than once.
func (r cutRun) askedOnce(t *testing.T) {
	t.Helper()
	seen := map[lookup]bool{}
	for _, l := range r.rec.lookups {
		if seen[l] {
			t.Errorf("%v asked twice", l)
		}
		seen[l] = true
	}
}

// withoutEvidence returns the JSON of res without its Evidence.
func withoutEvidence(t *testing.T, res *verifier.Result) string {
	t.Helper()
	c := *res
	c.Evidence = verifier.Evidence{}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// evidenceSubset reports whether every value of sub is in super, apart
// from the RRSIGs over records at qname: CutBySigner reads the answer
// before it finds an Opt-Out span below the signer's zone, where the label
// walk stops before asking for it.
func evidenceSubset(sub, super verifier.Evidence, qname string) bool {
	within := func(a, b map[string][]string) bool {
		for k, vs := range a {
			if strings.HasPrefix(k, qname+"/") {
				continue
			}
			for _, v := range vs {
				if !slices.Contains(b[k], v) {
					return false
				}
			}
		}
		return true
	}
	return within(sub.DNSKEYs, super.DNSKEYs) && within(sub.DSes, super.DSes) && within(sub.RRSIGs, super.RRSIGs)
}

// Every verdict case, under every chain shape, gives the same Result
// apart from Evidence with both ways of finding the cuts, and the
// signer's Evidence is part of the label walk's.
func TestCutBySigner_SameResultAsByLabel(t *testing.T) {
	shapes := map[string]*signer.NSEC3Options{
		"NSEC":            nil,
		"NSEC3 RFC 9276":  {},
		"salt+iterations": {Iterations: 3, Salt: []byte{0xab, 0xcd}},
		"opt-out":         {OptOut: true},
	}
	for shape, nsec3 := range shapes {
		h := buildHierarchyWith(t, nsec3)
		a := newAuthority(t, h, h.leaf)
		for _, tc := range verdictCases {
			t.Run(shape+"/"+tc.name, func(t *testing.T) {
				byLabel := runCuts(t, h, a, verifier.CutByLabel, tc.qname, tc.qtype)
				bySigner := runCuts(t, h, a, verifier.CutBySigner, tc.qname, tc.qtype)
				if got, want := withoutEvidence(t, bySigner.res), withoutEvidence(t, byLabel.res); got != want {
					t.Errorf("CutBySigner result\n%s\nwant (CutByLabel)\n%s", got, want)
				}
				if !evidenceSubset(bySigner.res.Evidence, byLabel.res.Evidence, tc.qname) {
					t.Errorf("CutBySigner Evidence %+v is not part of %+v", bySigner.res.Evidence, byLabel.res.Evidence)
				}
				// At most the extra answer query of a fallback.
				if len(bySigner.rec.lookups) > len(byLabel.rec.lookups)+1 {
					t.Errorf("CutBySigner made %d queries, CutByLabel %d", len(bySigner.rec.lookups), len(byLabel.rec.lookups))
				}
				bySigner.askedOnce(t)
			})
		}
	}
}

// A secure answer: the DS of the two cuts only, from the bottom up, and
// each lookup once.
func TestCutBySigner_AsksDSOfCutsOnly(t *testing.T) {
	h := buildHierarchy(t)
	a := newAuthority(t, h, h.leaf)

	byLabel := runCuts(t, h, a, verifier.CutByLabel, "www.example.test.", types.TypeA)
	if got, want := byLabel.rec.dsNames(), []string{"test.", "example.test.", "www.example.test."}; !slices.Equal(got, want) {
		t.Fatalf("CutByLabel DS queries = %v, want %v", got, want)
	}

	run := runCuts(t, h, a, verifier.CutBySigner, "www.example.test.", types.TypeA)
	if got, want := run.rec.dsNames(), []string{"example.test.", "test."}; !slices.Equal(got, want) {
		t.Errorf("CutBySigner DS queries = %v, want %v", got, want)
	}
	// The root DNSKEY, then the answer.
	if second := run.rec.lookups[1]; second != (lookup{"www.example.test.", types.TypeA}) {
		t.Errorf("second query = %v, want the answer", second)
	}
	run.askedOnce(t)
	if fb := run.fallbacks(); len(fb) != 0 {
		t.Errorf("fallbacks = %v, want none", fb)
	}
	if run.res.Verdict != verifier.VerdictSecure {
		t.Errorf("Verdict = %v", run.res.Verdict)
	}
}

// Negative answers and aliases use the signers too; each alias hop finds
// its own cuts.
func TestCutBySigner_NoFallbackForSignedAnswers(t *testing.T) {
	h := buildHierarchy(t)
	a := newAuthority(t, h, h.leaf)
	for _, q := range []lookup{
		{"nope.example.test.", types.TypeA},
		{"www.example.test.", types.TypeMX},
		{"wild.example.test.", types.TypeA},
		{"nope.test.", types.TypeA},
		{"test.", types.TypeMX},
		{"alias.example.test.", types.TypeA},
		{"x.wild.example.test.", types.TypeA},
	} {
		run := runCuts(t, h, a, verifier.CutBySigner, q.name, q.qtype)
		if fb := run.fallbacks(); len(fb) != 0 {
			t.Errorf("%v: fallbacks = %v, want none", q, fb)
		}
		for _, name := range run.rec.dsNames() {
			if name != "test." && name != "example.test." {
				t.Errorf("%v: DS asked at %s, not a cut", q, name)
			}
		}
	}
}

// rewriting changes the RRSIGs of the answers to (name, qtype): edit gets
// the fields of each RRSIG's presentation value and returns the RRSIGs
// to put in its place.
type rewriting struct {
	inner verifier.Resolver
	name  string
	qtype uint16
	edit  func(fields []string) [][]string
}

func (r rewriting) Query(ctx context.Context, name string, qtype uint16) (resolver.Response, error) {
	resp, err := r.inner.Query(ctx, name, qtype)
	if err != nil || name != r.name || qtype != r.qtype {
		return resp, err
	}
	var out []*zone.ResourceRecord
	for _, rr := range resp.Records {
		if rr.Type != types.TypeRRSIG {
			out = append(out, rr)
			continue
		}
		for _, fields := range r.edit(strings.Fields(rr.Value)) {
			c, err := zone.NewResourceRecord(rr.Label, rr.TTL, rr.Class, rr.Type, strings.Join(fields, " "))
			if err != nil {
				return resp, err
			}
			out = append(out, c)
		}
	}
	resp.Records = out
	return resp, nil
}

// rrsigSigner is the index of the signer name in an RRSIG's fields.
const rrsigSigner = 7

// withSigner returns fields with the signer replaced.
func withSigner(fields []string, signerName string) []string {
	c := slices.Clone(fields)
	c[rrsigSigner] = signerName
	return c
}

// Each reason to fall back, from an answer or DS RRset whose RRSIG
// signer was changed in transit. Whatever the verdict, the walk falls
// back once with the reason.
func TestCutBySigner_FallbackReasons(t *testing.T) {
	h := buildHierarchy(t)
	cases := []struct {
		name  string
		owner string
		qtype uint16
		edit  func([]string) [][]string
		want  string
	}{
		{"signer not an ancestor", "www.example.test.", types.TypeA,
			func(f []string) [][]string { return [][]string{withSigner(f, "other.test.")} },
			verifier.CutFallbackSignerNotAncestor},
		{"two signers", "www.example.test.", types.TypeA,
			func(f []string) [][]string { return [][]string{f, withSigner(f, "test.")} },
			verifier.CutFallbackSignerMismatch},
		{"DS signed by its own zone", "example.test.", types.TypeDS,
			func(f []string) [][]string { return [][]string{withSigner(f, "example.test.")} },
			verifier.CutFallbackDSChain},
		{"DS without RRSIG", "example.test.", types.TypeDS,
			func([]string) [][]string { return nil },
			verifier.CutFallbackDSChain},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			anchors, err := signer.RootAnchors(h.rootKSK)
			if err != nil {
				t.Fatal(err)
			}
			var fallbacks []string
			v, err := verifier.NewVerifier(
				verifier.WithResolver(rewriting{inner: newAuthority(t, h, h.leaf), name: tc.owner, qtype: tc.qtype, edit: tc.edit}),
				verifier.WithTrustAnchors(anchors),
				verifier.WithClock(func() time.Time { return now }),
				verifier.WithCutDiscovery(verifier.CutBySigner),
				verifier.WithStepHandler(func(e verifier.StepEvent) {
					if e.Kind == verifier.StepCutFallback {
						fallbacks = append(fallbacks, e.Zone+" "+e.Detail)
					}
				}),
			)
			if err != nil {
				t.Fatal(err)
			}
			validate(t, v, "www.example.test.", types.TypeA)
			if want := []string{"www.example.test. " + tc.want}; !slices.Equal(fallbacks, want) {
				t.Errorf("fallbacks = %v, want %v", fallbacks, want)
			}
		})
	}
}

// The answer below an unsigned delegation is a referral with the
// parent's NSEC and no SOA: no signer, so the label walk finds and
// proves the insecure delegation.
func TestCutBySigner_FallsBackForUnsignedAnswer(t *testing.T) {
	h := buildHierarchy(t)
	run := runCuts(t, h, newAuthority(t, h, h.leaf), verifier.CutBySigner, "www.insecure.test.", types.TypeA)
	if got, want := run.fallbacks(), []string{verifier.CutFallbackUnsigned}; !slices.Equal(got, want) {
		t.Errorf("fallbacks = %v, want %v", got, want)
	}
	if run.res.Verdict != verifier.VerdictInsecure || run.res.InsecureAt != "insecure.test." {
		t.Errorf("Verdict = %v at %q, want Insecure at insecure.test.", run.res.Verdict, run.res.InsecureAt)
	}
	run.askedOnce(t)
}
