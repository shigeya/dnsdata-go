package zone_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/zone"
)

// read returns the records ReadString finds in text, sorted by their text.
func read(t *testing.T, text string) []string {
	t.Helper()
	var z zone.Zone
	if err := z.ReadString(text); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, rr := range z.AllRecords() {
		out = append(out, rr.String())
	}
	slices.Sort(out)
	return out
}

// UF-047: a text with CR LF line ends has the same records, and no CR in them.
func TestReadString_CRLF(t *testing.T) {
	text := `$ORIGIN example.com.
$TTL 3600 ; an hour
@ IN SOA ns1.example.com. admin.example.com. ( 1 3600
  900 604800 86400 )
@ 60 IN A 192.0.2.1 ; a comment

  MX 10 mail.example.com.
www TXT "a b" c
`
	got := read(t, strings.ReplaceAll(text, "\n", "\r\n"))
	if want := read(t, text); len(want) != 4 || !slices.Equal(got, want) {
		t.Errorf("CR LF: %q\nLF:    %q", got, want)
	}
}

// UF-048 and UF-049: a line that is no record is skipped.
func TestReadString_SkipsALine(t *testing.T) {
	const ok = "ok.example. 60 IN A 192.0.2.1"
	for _, line := range []string{
		"bad.example. 60 IN NOPE x",
		"bad.example. 60 CH A 192.0.2.9",
		"bad.example. 60 IN a 192.0.2.9",
		"bad.example. 4294967296 IN A 192.0.2.9",
		"bad.example. 4294967296 A 192.0.2.9",
		"bad.example. 60 IN A",
		"$TTL 60\n$TTL 4294967296\nbad.example. A 192.0.2.9",
	} {
		if got := read(t, line+"\n"+ok+"\n"); !slices.Equal(got, []string{ok}) {
			t.Errorf("%q: read %q", line, got)
		}
	}
}

// Under $ORIGIN . a relative name gets the final dot, and no empty label.
func TestReadString_RootOrigin(t *testing.T) {
	got := read(t, "$ORIGIN .\nwww 60 A 192.0.2.1\n@ 60 NS a.\n")
	if want := []string{". 60 IN NS a.", "www. 60 IN A 192.0.2.1"}; !slices.Equal(got, want) {
		t.Errorf("read %q, want %q", got, want)
	}
}

// A class or type given as a number has 16 bits.
func TestNewResourceRecord_CodeOutOfRange(t *testing.T) {
	for _, code := range []int{-1, 65536, 65537} {
		if _, err := zone.NewResourceRecord("a.", 60, "IN", code, "x"); !errors.Is(err, zone.ErrPresentationFormat) {
			t.Errorf("type %d: %v, want ErrPresentationFormat", code, err)
		}
		if _, err := zone.NewResourceRecord("a.", 60, code, "A", "x"); !errors.Is(err, zone.ErrPresentationFormat) {
			t.Errorf("class %d: %v, want ErrPresentationFormat", code, err)
		}
	}
	if _, err := zone.NewResourceRecord("a.", 60, 1, 65535, "x"); err != nil {
		t.Errorf("type 65535: %v", err)
	}
}
