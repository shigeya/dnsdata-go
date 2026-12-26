package dnssec

import (
	"strings"

	"github.com/shigeya/dnsdata-go/internal/dnsname"
	"github.com/shigeya/dnsdata-go/zone"
)

// CompareCanonicalNames compares a and b in DNSSEC canonical name order
// per RFC 4034 §6.1: labels are compared right-to-left, case-folded to
// lower case, and a shorter ordered-prefix sorts lower than its
// extension. The return is the usual -1 / 0 / 1 convention.
//
// The trailing dot is treated as decoration: "com." and "com" compare
// equal, "" and "." both represent the root.
//
// Examples (from RFC 4034 §6.1):
//
//	example       < a.example
//	a.example     < yljkjljk.a.example
//	yljkjljk.a.example < Z.a.example   (lowercase folds the same)
//	Z.a.example   < zABC.a.EXAMPLE
//	zABC.a.EXAMPLE < z.example
//	z.example     < \001.z.example
//	\001.z.example < *.z.example
//	*.z.example   < \200.z.example
//
// It delegates to [zone.CompareCanonicalNames], which the zone package
// also uses for [zone.Zone.RecordsCanonical].
func CompareCanonicalNames(a, b string) int {
	return zone.CompareCanonicalNames(a, b)
}

// canonLabels returns the labels of name's canonical spelling, left-most
// first; an escaped dot stays in its label (UF-014). An empty name or bare
// "." returns nil.
func canonLabels(name string) []string {
	return dnsname.Labels(name)
}

// EqualCanonicalNames reports whether a and b are the same name: equal in
// their canonical wire form (RFC 4034 §6.2), whatever the case of their
// ASCII letters, the escapes and the final dot. Equivalent to
// CompareCanonicalNames(a, b) == 0. [zone.Zone] keeps its RRsets apart by
// the same rule.
func EqualCanonicalNames(a, b string) bool {
	return dnsname.Equal(a, b)
}

// LabelCount returns the number of labels in name, excluding the root
// label. "example.com." and "example.com" both return 2; "." returns
// 0. Used by wildcard handling (RFC 4034 §3.1.3) and ancestor walks.
func LabelCount(name string) int {
	return len(canonLabels(name))
}

// LastNLabels returns the right-most n labels of name as a
// fully-qualified domain name (with trailing dot). Returns "." if n
// is zero or larger than the label count of name.
func LastNLabels(name string, n int) string {
	labels := canonLabels(name)
	if n <= 0 || n > len(labels) {
		return "."
	}
	return strings.Join(labels[len(labels)-n:], ".") + "."
}
