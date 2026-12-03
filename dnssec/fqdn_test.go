package dnssec_test

import (
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec"
)

// UF-014: only a final dot that is not escaped is the root label, so
// `x\.` (relative) and `x\..` (absolute) are the same name, and `x\\.`
// is `x\\`.
func TestEqualCanonicalNames_EscapedFinalDot(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{`x\.`, `x\..`, true},
		{`X\.`, `x\..`, true},
		{`x\\.`, `x\\`, true},
		{`x\.`, `x\`, false},
		{`x\..`, `x.`, false},
	} {
		if got := dnssec.EqualCanonicalNames(c.a, c.b); got != c.want {
			t.Errorf("EqualCanonicalNames(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
