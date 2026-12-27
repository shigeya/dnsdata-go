package verifier

import (
	"encoding/binary"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/zone"
)

// soaMinimumOctets is the size of MINIMUM, the last field of SOA RDATA
// (RFC 1035 §3.3.13).
const soaMinimumOctets = 4

// negativeSOA returns the SOA at the apex of zoneName in z, as the
// authority section of a negative answer carries it (RFC 4035
// §3.1.3), when its signature verifies under the zone's keys. It
// returns nil when there is no SOA, its RDATA does not parse, or no
// RRSIG over it verifies: the SOA is not part of the denial proof
// (RFC 4035 §5.4), so its absence leaves the verdict as it is.
func (v *Verifier) negativeSOA(z *dnssec.Zone, zoneName string, w *work) *NegativeSOA {
	rrset := z.FindRRSet(zoneName, types.TypeSOA)
	if len(rrset) == 0 {
		return nil
	}
	rdata, err := signedRData(z, rrset[0])
	if err != nil || len(rdata) < soaMinimumOctets {
		return nil
	}
	if !w.sigs.verifiesIn(z, zoneName, zoneName, types.TypeSOA) {
		return nil
	}
	minimum := binary.BigEndian.Uint32(rdata[len(rdata)-soaMinimumOctets:])
	ttl := v.signedTTL(minTTL(rrset), w.sigs.verified(z, zoneName, zoneName, types.TypeSOA))
	return &NegativeSOA{
		Zone:        zoneName,
		TTL:         ttl,
		Minimum:     minimum,
		NegativeTTL: min(ttl, minimum),
	}
}

// minTTL is the smallest TTL in rrset, which must not be empty. The
// records of one RRset share a TTL (RFC 2181 §5.2); taking the
// smallest keeps a mismatched set from overstating it.
func minTTL(rrset []*zone.ResourceRecord) uint32 {
	ttl := rrset[0].TTL
	for _, rr := range rrset[1:] {
		ttl = min(ttl, rr.TTL)
	}
	return ttl
}
