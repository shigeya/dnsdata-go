package wire_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/wire"
)

// UF-014: names are presented with the RFC 1035 §5.1 escapes and read
// with them, so every label octet survives decode → encode.

func TestParseDomainName_EscapesSpecialOctets(t *testing.T) {
	for _, c := range []struct {
		octet byte
		want  string
	}{
		{'.', `a\.b.`},
		{'\\', `a\\b.`},
		{' ', `a\032b.`},
		{'\t', `a\009b.`},
		{0x00, `a\000b.`},
		{0x7f, `a\127b.`},
		{0x80, `a\128b.`},
		{0xa0, `a\160b.`},
		{0xff, `a\255b.`},
		{'-', `a-b.`},
		{'*', `a*b.`},
		{';', `a;b.`},
	} {
		msg := []byte{3, 'a', c.octet, 'b', 0}
		got, _, err := wire.ParseDomainName(msg, 0)
		if err != nil || got != c.want {
			t.Errorf("octet 0x%02x: ParseDomainName = %q, %v; want %q", c.octet, got, err, c.want)
		}
		if w, err := wire.WireToDomainName(msg); err != nil || w != c.want {
			t.Errorf("octet 0x%02x: WireToDomainName = %q, %v; want %q", c.octet, w, err, c.want)
		}
	}
}

func TestDomainName_EveryOctetRoundTrips(t *testing.T) {
	for o := 0; o < 256; o++ {
		msg := []byte{3, 'a', byte(o), 'b', 0}
		name, _, err := wire.ParseDomainName(msg, 0)
		if err != nil {
			t.Fatalf("octet 0x%02x: %v", o, err)
		}
		for _, c := range name {
			if c < 0x21 || c > 0x7e {
				t.Errorf("octet 0x%02x: presentation %q holds 0x%02x", o, name, c)
			}
		}
		back, err := wire.DomainNameToWirePreserveCase(name)
		if err != nil || !bytes.Equal(back, msg) {
			t.Errorf("octet 0x%02x: %q encodes to % x, %v; want % x", o, name, back, err, msg)
		}
	}
}

func TestDomainNameToWire_ReadsEscapes(t *testing.T) {
	for _, c := range []struct {
		name string
		want []byte
	}{
		{`a\.b.`, []byte{3, 'a', '.', 'b', 0}},
		{`a\\b.`, []byte{3, 'a', '\\', 'b', 0}},
		{`a\032b.c.`, []byte{3, 'a', ' ', 'b', 1, 'c', 0}},
		{`\065.`, []byte{1, 'a', 0}}, // lowercased after decoding
		{`a\;b.`, []byte{3, 'a', ';', 'b', 0}},
		{`a\.`, []byte{2, 'a', '.'}}, // an escaped dot does not make the name absolute
	} {
		got, err := wire.DomainNameToWire(c.name)
		if err != nil || !bytes.Equal(got, c.want) {
			t.Errorf("DomainNameToWire(%q) = % x, %v; want % x", c.name, got, err, c.want)
		}
	}
}

func TestDomainNameToWire_BadEscapes(t *testing.T) {
	for _, name := range []string{`a\256.`, `a\`, `a\12`, `a\1b.`} {
		if _, err := wire.DomainNameToWire(name); !errors.Is(err, wire.ErrBadEscape) {
			t.Errorf("DomainNameToWire(%q) err = %v, want ErrBadEscape", name, err)
		}
	}
}

func TestDomainNameToWire_LabelLengthCountsOctets(t *testing.T) {
	if _, err := wire.DomainNameToWire(strings.Repeat(`\000`, 63) + "."); err != nil {
		t.Errorf("63 escaped octets: %v", err)
	}
	if _, err := wire.DomainNameToWire(strings.Repeat(`\000`, 64) + "."); !errors.Is(err, wire.ErrLabelTooLong) {
		t.Errorf("64 escaped octets: err = %v, want ErrLabelTooLong", err)
	}
}

func TestSplitLabels(t *testing.T) {
	for _, c := range []struct {
		name string
		want []string
	}{
		{".", nil},
		{"", nil},
		{"example.com.", []string{"example", "com"}},
		{"example.com", []string{"example", "com"}},
		{`a\.b.c.`, []string{`a\.b`, "c"}},
		{`a\\.b.`, []string{`a\\`, "b"}},
		{`a\.`, []string{`a\.`}},
		{`a\046b.`, []string{`a\046b`}},
	} {
		if got := wire.SplitLabels(c.name); !slices.Equal(got, c.want) {
			t.Errorf("SplitLabels(%q) = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestIsFullyQualified(t *testing.T) {
	for name, want := range map[string]bool{
		".": true, "a.": true, `a\\.`: true, `a\\\.`: false, `a\.`: false, "a": false, "": false,
	} {
		if got := wire.IsFullyQualified(name); got != want {
			t.Errorf("IsFullyQualified(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestUnescapeLabel(t *testing.T) {
	got, err := wire.UnescapeLabel(`a\.b\032\\`)
	if err != nil || got != "a.b \\" {
		t.Errorf("UnescapeLabel = %q, %v", got, err)
	}
	if _, err := wire.UnescapeLabel(`a\9`); !errors.Is(err, wire.ErrBadEscape) {
		t.Errorf("UnescapeLabel(a\\9) err = %v, want ErrBadEscape", err)
	}
}
