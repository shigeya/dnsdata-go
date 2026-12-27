package memory_test

import (
	"context"
	"slices"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

// maxIterations is the largest NSEC3 iteration count the verifier uses.
const maxIterations = 50

func TestHierarchy_NSEC3IterationsAtTheLimit(t *testing.T) {
	checkVerdicts(t, buildHierarchyWith(t, &signer.NSEC3Options{Iterations: maxIterations}))
}

// Above the limit an NSEC3 proves nothing: what needs a denial is not
// Secure and not Insecure, and an answer that needs none stays Secure.
func TestHierarchy_NSEC3IterationsAboveTheLimit(t *testing.T) {
	for _, iterations := range []uint16{maxIterations + 1, 1000} {
		h := buildHierarchyWith(t, &signer.NSEC3Options{Iterations: iterations})
		byLabel := hashLimitVerifier(t, h, nil, verifier.CutByLabel)
		bySigner := hashLimitVerifier(t, h, nil, verifier.CutBySigner)
		for _, tc := range []struct {
			name  string
			qname string
			qtype uint16
			want  verifier.Verdict
		}{
			{"positive answer", "www.example.test.", types.TypeA, verifier.VerdictSecure},
			{"CNAME followed", "alias.example.test.", types.TypeA, verifier.VerdictSecure},
			{"name does not exist", "nope.example.test.", types.TypeA, verifier.VerdictIndeterminate},
			{"type does not exist", "www.example.test.", types.TypeMX, verifier.VerdictIndeterminate},
			{"wildcard expansion", "x.wild.example.test.", types.TypeA, verifier.VerdictBogus},
			{"unsigned delegation", "www.insecure.test.", types.TypeA, verifier.VerdictIndeterminate},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for mode, v := range map[string]*verifier.Verifier{"by label": byLabel, "by signer": bySigner} {
					res := validate(t, v, tc.qname, tc.qtype)
					if res.Verdict != tc.want {
						t.Errorf("%d iterations, %s: Verdict = %v (%s), want %v", iterations, mode, res.Verdict, res.ReasonCode, tc.want)
					}
				}
			})
		}
	}
}

// An answer can have NSEC3s above the limit next to others. Those above take
// no part: they neither spoil a proof of the others nor complete one.
func TestHierarchy_NSEC3IterationsMixed(t *testing.T) {
	q := question{"nope.example.test.", types.TypeA}
	ds := question{q.name, types.TypeDS} // the label walk asks it too, and gets a denial
	denial := func(h *hierarchy) []*zone.ResourceRecord {
		resp, err := newAuthority(t, h, h.leaf).Query(context.Background(), q.name, q.qtype)
		if err != nil {
			t.Fatal(err)
		}
		return resp.Records
	}
	h := buildHierarchyWith(t, &signer.NSEC3Options{Iterations: maxIterations})
	usable := denial(h)
	above := denial(buildHierarchyWith(t, &signer.NSEC3Options{Iterations: maxIterations + 1}))
	for _, m := range containModes {
		for _, records := range [][]*zone.ResourceRecord{joined(above, usable), joined(usable, above)} {
			v := hashLimitVerifier(t, h, edits{q: replacing(records...), ds: replacing()}, m.mode)
			if res := validate(t, v, q.name, q.qtype); res.Verdict != verifier.VerdictSecureNXDomain {
				t.Errorf("%s, both: Verdict = %v (%s), want SecureNXDomain", m.name, res.Verdict, res.ReasonCode)
			}
		}
		for _, left := range ofType(usable, types.TypeNSEC3) {
			others := slices.DeleteFunc(slices.Clone(usable), func(rr *zone.ResourceRecord) bool { return rr.Label == left.Label })
			v := hashLimitVerifier(t, h, edits{q: replacing(joined(above, others)...), ds: replacing()}, m.mode)
			if res := validate(t, v, q.name, q.qtype); res.Verdict != verifier.VerdictIndeterminate {
				t.Errorf("%s, without %s: Verdict = %v (%s), want Indeterminate", m.name, left.Label, res.Verdict, res.ReasonCode)
			}
		}
	}
}
