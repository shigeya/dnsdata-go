package wire

import (
	"errors"
	"fmt"
	"strings"
)

// Errors returned by domain name codec functions.
var (
	ErrLabelTooLong = errors.New("dns label exceeds 63 octets")
	ErrNameTooLong  = errors.New("dns name exceeds 255 octets")
	ErrTruncated    = errors.New("dns name wire data truncated")
	ErrCompressed   = errors.New("dns name uses compression pointer")
	// ErrEmptyLabel reports a name such as "a..b." or ".a."; only the
	// root, ".", has an empty label.
	ErrEmptyLabel = errors.New("dns name has an empty label")
	// ErrNotASCII reports a character outside ASCII in a name. An octet
	// above 127 is written \DDD (RFC 1035 §5.1), and an internationalized
	// domain name with A-labels ("xn--...", RFC 5890).
	ErrNotASCII = errors.New("dns name has a character outside ASCII")
)

// DomainNameToWire encodes a textual domain name into uncompressed DNS
// wire format. A trailing 0x00 octet is appended only when the input ends
// with a dot (matching RFC 1035 absolute-name convention).
//
// ASCII uppercase letters are lowercased per RFC 4034 §6.2; all other
// bytes are copied verbatim.
//
// Returns [ErrLabelTooLong] if any label exceeds 63 octets,
// [ErrNameTooLong] if the encoded form would exceed 255 octets,
// [ErrBadEscape], [ErrEmptyLabel] or [ErrNotASCII].
func DomainNameToWire(name string) ([]byte, error) {
	return domainNameToWire(name, asciiToLower)
}

// DomainNameToWirePreserveCase is [DomainNameToWire] without the
// lowercasing: every byte of every label is copied verbatim. It encodes
// names in the RDATA of types that are not on the RFC 4034 §6.2 list of
// types whose canonical form lowercases embedded names — NSEC (removed
// from the list by RFC 6840 §5.1) and every type defined later, such as
// SVCB / HTTPS. UPSTREAM_FEEDBACK.md UF-008.
func DomainNameToWirePreserveCase(name string) ([]byte, error) {
	return domainNameToWire(name, func(b byte) byte { return b })
}

// domainNameToWire is the shared encoder; fold maps each label octet.
// A backslash starts an RFC 1035 §5.1 escape (\X or \DDD, UF-014); only
// a dot that is not escaped ends a label.
func domainNameToWire(name string, fold func(byte) byte) ([]byte, error) {
	out := make([]byte, 0, len(name)+1)
	label := make([]byte, 0, maxLabelLen)
	l := len(name)
	for i := 0; i < l; {
		label = label[:0]
		for i < l && name[i] != '.' {
			c := name[i]
			i++
			if c == '\\' {
				var err error
				if c, i, err = unescapeAt(name, i-1); err != nil {
					return nil, err
				}
			} else if c > maxASCII {
				return nil, fmt.Errorf("%w: %q", ErrNotASCII, name)
			}
			label = append(label, fold(c))
		}
		if len(label) == 0 && l > 1 {
			return nil, fmt.Errorf("%w: %q", ErrEmptyLabel, name)
		}
		if len(label) != 0 {
			if len(label) > maxLabelLen {
				return nil, fmt.Errorf("%w: %d octets", ErrLabelTooLong, len(label))
			}
			out = append(out, byte(len(label)))
			out = append(out, label...)
		}
		if i < l { // consumed a dot
			i++
			if i == l { // trailing dot → absolute name
				out = append(out, 0x00)
			}
		}
	}
	if len(out) > maxNameLen {
		return nil, fmt.Errorf("%w: %d octets", ErrNameTooLong, len(out))
	}
	return out, nil
}

// Name limits of RFC 1035 §2.3.4.
const (
	maxLabelLen = 63
	maxNameLen  = 255
)

// WireToDomainName decodes an uncompressed DNS name from wire format.
// The returned string ends with a dot iff the input was terminated by a
// 0x00 octet (i.e., is an absolute name).
//
// Returns [ErrCompressed] if a compression pointer (top two bits = 11) is
// encountered and [ErrTruncated] if the buffer ends mid-label.
//
// Label octets are presented with the RFC 1035 §5.1 escapes (UF-014).
func WireToDomainName(wire []byte) (string, error) {
	var out strings.Builder
	l := len(wire)
	for i := 0; i < l; {
		s := wire[i]
		switch {
		case s == 0x00:
			out.WriteByte('.')
			i++
		case s&0xC0 != 0:
			return "", fmt.Errorf("%w at offset %d", ErrCompressed, i)
		default:
			if i+1+int(s) > l {
				return "", fmt.Errorf("%w: label of %d octets at offset %d", ErrTruncated, s, i)
			}
			if i != 0 {
				out.WriteByte('.')
			}
			i++
			appendEscapedLabel(&out, wire[i:i+int(s)])
			i += int(s)
		}
	}
	return out.String(), nil
}

// asciiToLower lowercases an ASCII letter and passes other bytes
// through unchanged. Matches the canonical-form rule of RFC 4034 §6.2.
func asciiToLower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}
