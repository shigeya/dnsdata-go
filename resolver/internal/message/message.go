// Package message turns a DNS response message into a
// [resolver.Response]. The auth, DoH and DoT clients share it.
package message

import (
	"errors"

	"github.com/shigeya/dnsdata-go/resolver"
	"github.com/shigeya/dnsdata-go/wire"
	"github.com/shigeya/dnsdata-go/zone"
)

// ErrTruncated reports a response with the TC flag set.
var ErrTruncated = errors.New("response truncated (TC flag set)")

// IsTruncated reports whether the TC flag of the DNS header of raw is
// set.
func IsTruncated(raw []byte) bool {
	return len(raw) >= 4 && raw[2]&0x02 != 0
}

// ToResponse parses raw and returns its answer and authority records
// as presentation-form [zone.ResourceRecord] values, with the AD bit
// and RCODE of its header. The authority section carries the NSEC /
// NSEC3 proofs a verifier needs (RFC 4035 §3.1.3); the additional
// section (glue, EDNS OPT) is ignored. Errors come from parsing the
// message or a record; callers wrap them with their own sentinel.
//
// A response with the TC flag set is [ErrTruncated] whatever it
// carries: records may be missing from it, and a verifier cannot tell a
// missing signature or proof from one that does not exist (RFC 2181 §9).
func ToResponse(raw []byte) (resolver.Response, error) {
	if IsTruncated(raw) {
		return resolver.Response{}, ErrTruncated
	}
	msg, err := wire.ParseMessage(raw)
	if err != nil {
		return resolver.Response{}, err
	}
	out := resolver.Response{
		AD:      msg.Header.AD(),
		RCode:   msg.Header.RCode(),
		Records: make([]*zone.ResourceRecord, 0, len(msg.Answer)+len(msg.Authority)),
	}
	for _, rr := range append(append([]wire.RawRR(nil), msg.Answer...), msg.Authority...) {
		rec, err := toResourceRecord(msg.Raw, rr)
		if err != nil {
			return resolver.Response{}, err
		}
		out.Records = append(out.Records, rec)
	}
	return out, nil
}

func toResourceRecord(raw []byte, rr wire.RawRR) (*zone.ResourceRecord, error) {
	value, err := wire.RDataToString(raw, rr.Type, rr.RData, rr.RDataStart)
	if err != nil {
		return nil, err
	}
	// The RDATA octets ride along so the record encodes for signature
	// checks even when no handler is registered for its type.
	return zone.NewResourceRecordWithRData(rr.Name, rr.TTL, rr.Class, rr.Type, value, rr.RData)
}
