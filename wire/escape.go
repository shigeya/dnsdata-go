package wire

import (
	"errors"
	"fmt"
	"strings"
)

// ErrBadEscape reports a backslash escape in a name that RFC 1035 §5.1
// does not allow: a backslash at the end, or a \DDD that is not three
// decimal digits or is above 255.
var ErrBadEscape = errors.New("dns name has a bad escape")

// Presentation bounds: octets outside printableMin..printableMax are
// written as \DDD.
const (
	printableMin = 0x21
	printableMax = 0x7e
	escapeDigits = 3
	maxOctet     = 255
	maxASCII     = 0x7f
)

// appendEscapedLabel writes label in presentation form (RFC 1035 §5.1,
// UF-014): '.' and '\' as \. and \\, any octet outside 0x21–0x7e as
// \DDD, the rest as they are.
func appendEscapedLabel(b *strings.Builder, label []byte) {
	for _, c := range label {
		switch {
		case c == '.' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < printableMin || c > printableMax:
			fmt.Fprintf(b, "\\%03d", c)
		default:
			b.WriteByte(c)
		}
	}
}

// unescapeAt reads the escape that starts with the backslash at name[i]
// and returns its octet and the index after it.
func unescapeAt(name string, i int) (byte, int, error) {
	if i+1 >= len(name) {
		return 0, 0, fmt.Errorf("%w: backslash at the end of %q", ErrBadEscape, name)
	}
	if name[i+1] > maxASCII {
		return 0, 0, fmt.Errorf("%w: %q", ErrNotASCII, name)
	}
	if !isDigit(name[i+1]) {
		return name[i+1], i + 2, nil
	}
	if i+1+escapeDigits > len(name) {
		return 0, 0, fmt.Errorf("%w: short \\DDD in %q", ErrBadEscape, name)
	}
	v := 0
	for _, d := range []byte(name[i+1 : i+1+escapeDigits]) {
		if !isDigit(d) {
			return 0, 0, fmt.Errorf("%w: short \\DDD in %q", ErrBadEscape, name)
		}
		v = v*10 + int(d-'0')
	}
	if v > maxOctet {
		return 0, 0, fmt.Errorf("%w: \\%03d in %q", ErrBadEscape, v, name)
	}
	return byte(v), i + 1 + escapeDigits, nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// UnescapeLabel returns the octets of one label in presentation form
// (as [SplitLabels] returns it), with its escapes read.
func UnescapeLabel(label string) (string, error) {
	out := make([]byte, 0, len(label))
	for i := 0; i < len(label); {
		if label[i] != '\\' {
			out = append(out, label[i])
			i++
			continue
		}
		c, next, err := unescapeAt(label, i)
		if err != nil {
			return "", err
		}
		out = append(out, c)
		i = next
	}
	return string(out), nil
}

// IsFullyQualified reports whether a name in presentation form ends
// with a dot that is not escaped (`a.` and `a\\.` do, `a\.` does not).
func IsFullyQualified(name string) bool {
	if !strings.HasSuffix(name, ".") {
		return false
	}
	backslashes := 0
	for i := len(name) - 2; i >= 0 && name[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 0
}

// TrimFinalDot returns name without its final dot when that dot is not
// escaped ([IsFullyQualified]), and name as it is otherwise: `a.` gives
// `a`, `a\.` stays `a\.`.
func TrimFinalDot(name string) string {
	if IsFullyQualified(name) {
		return name[:len(name)-1]
	}
	return name
}

// SplitLabels splits a name in presentation form into its labels,
// left-most first, still in presentation form. Only a dot that is not
// escaped separates labels, and a final such dot (the root) is dropped;
// the root, "." or "", has no labels. A malformed escape is left in the
// label it is in.
func SplitLabels(name string) []string {
	var labels []string
	start := 0
	for i := 0; i < len(name); i++ {
		switch name[i] {
		case '\\':
			i++ // the escaped octet, or the first digit of \DDD, is not a separator
		case '.':
			labels = append(labels, name[start:i])
			start = i + 1
		}
	}
	if start < len(name) {
		labels = append(labels, name[start:])
	}
	if len(labels) == 1 && labels[0] == "" {
		return nil
	}
	return labels
}
