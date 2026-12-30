package dnsname_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/internal/dnsname"
	"github.com/shigeya/dnsdata-go/wire"
)

// TestAsciiLower: letters outside ASCII that a Unicode mapping takes to an
// ASCII one, or to a lower-case one, are left as they are (RFC 4343).
func TestAsciiLower(t *testing.T) {
	for in, want := range map[string]string{
		"aZ-9.": "az-9.", "\u212a\u017fS": "\u212a\u017fs", "\u00c9T\u00c9": "\u00c9t\u00c9", "\xc0A": "\xc0a",
	} {
		if got := dnsname.AsciiLower(in); got != want {
			t.Errorf("AsciiLower(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonical(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"", "."},
		{".", "."},
		{"..", ".."},
		{"example.com.", "example.com."},
		{"example.com", "example.com."},
		{"Example.COM.", "example.com."},
		{`\101xample.com.`, "example.com."}, // \101 is 'e'
		{`\069xample.com.`, "example.com."}, // \069 is 'E'
		{`\e\xample.com.`, "example.com."},
		{"Example..com", "example..com."},
		{`a\.b.com.`, `a\.b.com.`},
		{`a\046b.com.`, `a\.b.com.`},
		{`a\\.com.`, `a\\.com.`},
		{`a\.`, `a\..`}, // the dot belongs to the label
		{"\u212a.Test", "\u212a.test."},
		{"\xff.test.", "\xff.test."},
		{`\226\132\170.test.`, `\226\132\170.test.`},
		{"a b.test.", `a\032b.test.`},
		{`BAD\25.test`, `bad\25.test.`},
	} {
		got := dnsname.Canonical(tc.name)
		if got != tc.want {
			t.Errorf("Canonical(%q) = %q, want %q", tc.name, got, tc.want)
		}
		if again := dnsname.Canonical(got); again != got {
			t.Errorf("Canonical(%q) = %q, not stable", got, again)
		}
	}
}

// TestCanonical_AgreesWithTheWireForm: two names are Equal exactly when
// they encode to the same canonical octets.
func TestCanonical_AgreesWithTheWireForm(t *testing.T) {
	names := []string{
		".", "k.test.", "K.test.", `\226\132\170.test.`, `\107.test.`, `\075.test.`, `\k.test.`,
		`k\.test.`, `k\046test.`, "s.test.", `\197\191.test.`, `\255.test.`,
		strings.Repeat("a", 63) + ".test.", strings.Repeat("A", 63) + ".test.",
	}
	absolute := func(name string) []byte {
		w, err := wire.DomainNameToWire(name)
		if err != nil {
			t.Fatal(err)
		}
		if !wire.IsFullyQualified(name) {
			w = append(w, 0)
		}
		return w
	}
	for _, a := range names {
		for _, b := range names {
			if got, want := dnsname.Equal(a, b), bytes.Equal(absolute(a), absolute(b)); got != want {
				t.Errorf("Equal(%q, %q) = %v, want %v", a, b, got, want)
			}
		}
	}
}

func TestCanonical_MalformedEqualsOnlyItself(t *testing.T) {
	long := strings.Repeat("a", 64) + ".test."
	for _, name := range []string{long, `\999.test.`, strings.Repeat("a.", 200),
		"a..test.", ".a.test.", "a.test..", "\u212a.test.", "\xff.test."} {
		if !dnsname.Equal(name, strings.Replace(name, "test", "TEST", 1)) || dnsname.Equal(name, "a.test.") ||
			dnsname.Equal(name, `\226\132\170.test.`) || dnsname.Equal(name, `\255.test.`) {
			t.Errorf("Equal does not treat %q as a name of its own", name)
		}
	}
}

func TestLabels(t *testing.T) {
	for _, tc := range []struct {
		name string
		want []string
	}{
		{".", nil},
		{"", nil},
		{`A\.b.Test`, []string{`a\.b`, "test"}},
		{"a..test.", []string{"a", "", "test"}},
	} {
		if got := dnsname.Labels(tc.name); !slices.Equal(got, tc.want) {
			t.Errorf("Labels(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}
