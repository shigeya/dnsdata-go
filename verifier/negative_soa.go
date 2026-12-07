package verifier

import (
	"strconv"
	"strings"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/zone"
)

// soaMinimumField is the index of MINIMUM among the seven SOA RDATA
// fields in presentation form (MNAME RNAME SERIAL REFRESH RETRY EXPIRE
// MINIMUM; RFC 1035 §3.3.13).
const soaMinimumField = 6

// soaFieldCount is the number of SOA RDATA fields in presentation form.
const soaFieldCount = 7

// negativeSOA returns the SOA at the apex of zoneName in z, as the
// authority section of a negative answer carries it (RFC 4035
// §3.1.3), when its signature verifies under the zone's keys. It
// returns nil when there is no SOA, its RDATA does not parse, or no
// RRSIG over it verifies: the SOA is not part of the denial proof
// (RFC 4035 §5.4), so its absence leaves the verdict as it is.
func negativeSOA(z *dnssec.Zone, zoneName string) *NegativeSOA {
	rrset := z.FindRRSet(zoneName, types.TypeSOA)
	if len(rrset) == 0 {
		return nil
	}
	minimum, ok := soaMinimum(rrset[0].Value)
	if !ok {
		return nil
	}
	verified, err := z.VerifyRRSet(zoneName, types.TypeSOA, dnssec.KeyModeNone, "")
	if err != nil || !verified {
		return nil
	}
	ttl := minTTL(rrset)
	return &NegativeSOA{
		Zone:        zoneName,
		TTL:         ttl,
		Minimum:     minimum,
		NegativeTTL: min(ttl, minimum),
	}
}

// soaMinimum parses the MINIMUM field out of SOA RDATA in presentation
// form.
func soaMinimum(value string) (uint32, bool) {
	fields := strings.Fields(value)
	if len(fields) < soaFieldCount {
		return 0, false
	}
	n, err := strconv.ParseUint(fields[soaMinimumField], 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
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
