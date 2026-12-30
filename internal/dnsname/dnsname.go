// Package dnsname gives a domain name in presentation form the one
// spelling every package of this module compares and looks it up by.
//
// Two names are the same when their canonical wire forms are (RFC 4034
// §6.2), the octets an RRSIG covers. Only ASCII letters are case-folded
// (RFC 4343); [strings.ToLower] and [strings.EqualFold] also map letters
// outside ASCII, such as U+212A to "k", and so take different names for
// one.
package dnsname

import (
	"strings"

	"github.com/shigeya/dnsdata-go/wire"
)

// Canonical returns the canonical spelling of name: fully qualified, ASCII
// letters in lower case, and each octet written as it is or as the escape
// a name read off the wire gets (RFC 1035 §5.1); "" is the root.
//
// A name with no wire form (a malformed escape, an empty label, a character
// outside ASCII, a label or a name that is too long) is returned with its
// ASCII letters in lower case and a final dot. It equals no well-formed name.
func Canonical(name string) string {
	if isCanonical(name) {
		return name
	}
	w, err := wire.DomainNameToWire(name)
	if err != nil {
		return qualified(AsciiLower(name))
	}
	if !wire.IsFullyQualified(name) {
		w = append(w, 0)
	}
	text, err := wire.WireToDomainName(w)
	if err != nil {
		return qualified(AsciiLower(name))
	}
	return text
}

// Equal reports whether a and b are the same name.
func Equal(a, b string) bool {
	return a == b || Canonical(a) == Canonical(b)
}

// Labels returns the labels of name's canonical spelling, left-most first,
// still in presentation form. The root has none.
func Labels(name string) []string {
	return wire.SplitLabels(Canonical(name))
}

// AsciiLower lower-cases the ASCII letters of s and leaves every other
// octet as it is.
func AsciiLower(s string) string {
	if !strings.ContainsFunc(s, isUpper) {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if isUpper(rune(c)) {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func isUpper(r rune) bool { return r >= 'A' && r <= 'Z' }

// AsciiUpper upper-cases the ASCII letters of s and leaves every other
// octet as it is.
func AsciiUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
}

// maxLabel is the longest label (RFC 1035 §2.3.4).
const maxLabel = 63

// maxPlain bounds the names isCanonical decides on, so that it need not
// count towards the 255 octets of a wire form.
const maxPlain = 254

// isCanonical reports, without encoding it, that name is its own
// canonical spelling. It may answer false for one that is.
func isCanonical(name string) bool {
	if name == "." {
		return true
	}
	if len(name) > maxPlain || !strings.HasSuffix(name, ".") {
		return false
	}
	label := 0
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '.':
			if label == 0 {
				return false
			}
			label = 0
			continue
		case c <= ' ' || c > '~' || c == '\\' || isUpper(rune(c)):
			return false
		}
		if label++; label > maxLabel {
			return false
		}
	}
	return true
}

func qualified(name string) string {
	if wire.IsFullyQualified(name) {
		return name
	}
	return name + "."
}
