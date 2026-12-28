// Package rdata holds what several packages need to know about the layout
// of RDATA.
package rdata

import "bytes"

// A layout is the fields that RDATA starts with, up to its last name: name,
// characterString, or a number of octets.
type layout []int

const (
	name            = -1
	characterString = -2
)

// canonicalLayouts has the types whose names are lowercase in the canonical
// form: the list of RFC 4034 §6.2 without NSEC (RFC 6840 §5.1) and HINFO,
// which holds no name. A6 is in layoutOf. Later types are not on it, and
// none may be added (RFC 3597 §7).
var canonicalLayouts = map[uint16]layout{
	2:  {name},                                                       // NS
	3:  {name},                                                       // MD
	4:  {name},                                                       // MF
	5:  {name},                                                       // CNAME
	6:  {name, name},                                                 // SOA
	7:  {name},                                                       // MB
	8:  {name},                                                       // MG
	9:  {name},                                                       // MR
	12: {name},                                                       // PTR
	14: {name, name},                                                 // MINFO
	15: {2, name},                                                    // MX
	17: {name, name},                                                 // RP
	18: {2, name},                                                    // AFSDB
	21: {2, name},                                                    // RT
	24: {18, name},                                                   // SIG
	26: {2, name, name},                                              // PX
	30: {name},                                                       // NXT
	33: {6, name},                                                    // SRV
	35: {4, characterString, characterString, characterString, name}, // NAPTR
	36: {2, name},                                                    // KX
	39: {name},                                                       // DNAME
	46: {18, name},                                                   // RRSIG
}

const (
	typeA6           = 38
	a6MaxPrefix      = 128
	a6AddressOctets  = 16
	maxLabelOctets   = 63
	upperToLowerCase = 'a' - 'A'
)

// Canonical returns the canonical form (RFC 4034 §6.2) of rdata, the
// uncompressed RDATA of a record of type rrtype: the names in it with the
// letters A to Z in lowercase, for the types where the form asks for that.
// It returns rdata itself when nothing changes, which includes RDATA that
// does not have the shape of its type, and never writes to it.
func Canonical(rrtype uint16, rdata []byte) []byte {
	pos := 0
	var names [][2]int
	for _, field := range layoutOf(rrtype, rdata) {
		start := pos
		switch field {
		case name:
			end, ok := nameEnd(rdata, start)
			if !ok {
				return rdata
			}
			names = append(names, [2]int{start, end})
			pos = end
		case characterString:
			if start >= len(rdata) {
				return rdata
			}
			pos = start + 1 + int(rdata[start])
		default:
			pos = start + field
		}
	}
	out := rdata
	for _, n := range names {
		for i := n[0]; i < n[1]; i++ {
			// The length of a label is below 'A'.
			if c := rdata[i]; c >= 'A' && c <= 'Z' {
				if &out[0] == &rdata[0] {
					out = bytes.Clone(rdata)
				}
				out[i] = c + upperToLowerCase
			}
		}
	}
	return out
}

func layoutOf(rrtype uint16, rdata []byte) layout {
	if rrtype != typeA6 {
		return canonicalLayouts[rrtype]
	}
	// RFC 2874 §3.1: the length of the prefix, the rest of the address, and
	// the name of the prefix unless its length is 0.
	if len(rdata) == 0 || rdata[0] == 0 || rdata[0] > a6MaxPrefix {
		return nil
	}
	return layout{1 + a6AddressOctets - int(rdata[0])/8, name}
}

// nameEnd returns the offset just past the uncompressed name at pos.
func nameEnd(rdata []byte, pos int) (int, bool) {
	for pos < len(rdata) {
		n := int(rdata[pos])
		if n > maxLabelOctets {
			return 0, false
		}
		pos += 1 + n
		if n == 0 {
			return pos, true
		}
	}
	return 0, false
}
