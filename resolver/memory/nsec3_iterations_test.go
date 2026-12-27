package memory_test

import (
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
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
		v := newVerifier(t, h, newAuthority(t, h, h.leaf), now)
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
				res := validate(t, v, tc.qname, tc.qtype)
				if res.Verdict != tc.want {
					t.Errorf("%d iterations: Verdict = %v (%s), want %v", iterations, res.Verdict, res.ReasonCode, tc.want)
				}
			})
		}
	}
}
