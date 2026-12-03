package wire

import (
	"bytes"
	"testing"

	"github.com/shigeya/dnsdata-go/types"
)

// UF-014: a name whose last label ends in an escaped dot (`a\.`) is
// relative; only a final dot that is not escaped makes a name absolute.

// questionOffset is where the question name starts: after the
// 12-octet header (RFC 1035 §4.1.1).
const questionOffset = 12

func TestEnsureFQDN_EscapedFinalDot(t *testing.T) {
	for in, want := range map[string]string{
		`a\.`:   `a\..`,
		`a\\.`:  `a\\.`,
		`a\\\.`: `a\\\..`,
		"a.":    "a.",
		"a":     "a.",
		"":      ".",
	} {
		if got := ensureFQDN(in); got != want {
			t.Errorf("ensureFQDN(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBuildQuery_EscapedFinalDotIsRelative(t *testing.T) {
	msg, err := BuildQueryWithID(1, `a\.`, types.TypeA)
	if err != nil {
		t.Fatalf("BuildQueryWithID: %v", err)
	}
	// Compare whole messages: a name without its root label would still
	// parse, ended by the 0x00 high octet of QTYPE.
	want, err := BuildQueryWithID(1, `a\..`, types.TypeA)
	if err != nil || !bytes.Equal(msg, want) {
		t.Errorf("query for a\\. = % x, want the query for a\\.. % x (%v)", msg, want, err)
	}
	name, _, err := ParseDomainName(msg, questionOffset)
	if err != nil || name != `a\..` {
		t.Errorf("question name = %q, %v; want %q", name, err, `a\..`)
	}
}

func TestTrimFinalDot(t *testing.T) {
	for in, want := range map[string]string{
		"a.":    "a",
		`a\.`:   `a\.`,
		`a\\.`:  `a\\`,
		`a\..`:  `a\.`,
		".":     "",
		"":      "",
		"a.b":   "a.b",
		"a.b.":  "a.b",
		`\\\..`: `\\\.`,
	} {
		if got := TrimFinalDot(in); got != want {
			t.Errorf("TrimFinalDot(%q) = %q, want %q", in, got, want)
		}
	}
}
