package verifier

import (
	"time"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/internal/dnsname"
	"github.com/shigeya/dnsdata-go/internal/rdata"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/wire"
	"github.com/shigeya/dnsdata-go/zone"
)

// What a Result says about a record comes from here: an RRSIG covers the
// RDATA octets, the owner name in canonical form and the original TTL, not
// the text and the TTL the record was received with.

// rdLengthOctets is the size of the RDLENGTH that starts a wire body.
const rdLengthOctets = 2

// signedRData returns the RDATA octets of rr, a record of z, that an RRSIG
// over it is checked against.
func signedRData(z *dnssec.Zone, rr *zone.ResourceRecord) ([]byte, error) {
	var b wire.Builder
	if err := rr.WireBodyWith(z.Registry(), &b); err != nil {
		return nil, err
	}
	body := b.Clone()
	if len(body) < rdLengthOctets {
		return nil, nil
	}
	return rdata.Canonical(rr.Type, body[rdLengthOctets:]), nil
}

// signedValue returns the presentation form of rdata, the [signedRData] of
// rr. A value with other text in it, or with a number its field cannot
// hold, can encode to the same octets.
func signedValue(rr *zone.ResourceRecord, rdata []byte) string {
	text, err := wire.RDataToString(rdata, rr.Type, rdata, 0)
	if err != nil {
		text = wire.FormatGenericRData(rdata)
	}
	switch rr.Type {
	case types.TypeNS, types.TypeCNAME, types.TypePTR, types.TypeDNAME, types.TypeMX, types.TypeSOA, types.TypeSRV, types.TypeNSEC:
		// Case has a meaning in none of the fields next to the names.
		return spelledAs(text, rr.Value)
	}
	return text
}

// signedName returns the name received as name, in an owner or a signer
// field.
func signedName(name string) string {
	return spelledAs(dnsname.Canonical(name), name)
}

// spelledAs returns received if it is signed but for the case of ASCII
// letters, which the canonical form of a name does not keep, and signed
// otherwise.
func spelledAs(signed, received string) string {
	if dnsname.AsciiLower(received) == dnsname.AsciiLower(signed) {
		return received
	}
	return signed
}

// signedTTL returns ttl, as received, or the longest time one of sigs, the
// verified ones over the record, lets it be used if that is shorter: the TTL
// it was received with itself (UF-071), its original TTL, and no longer than
// until it expires (RFC 4035 §5.3.3).
func (v *Verifier) signedTTL(ttl uint32, sigs []signedRR) uint32 {
	now := time.Now()
	if v.now != nil {
		now = v.now()
	}
	var longest int64
	for _, s := range sigs {
		// The time left, of times of 32 bits that start again at 0 (UF-070).
		left := int32(uint32(s.sig.Expire) - uint32(now.Unix()))
		longest = max(longest, min(int64(s.rr.TTL), int64(s.sig.OriginalTTL), int64(left)))
	}
	return uint32(min(int64(ttl), longest))
}
