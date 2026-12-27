package verifier

import (
	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
)

// work is what one Validate call has computed so far, with the limits on
// how much it computes.
type work struct {
	hashes   *nsec3Hashes
	sigs     *sigChecker
	evidence map[evidenceRef]struct{} // what Result.Evidence holds
}

func newWork(newZone func() *dnssec.Zone) *work {
	return &work{hashes: newNSEC3Hashes(), sigs: newSigChecker(newZone), evidence: map[evidenceRef]struct{}{}}
}

// nextAnswer drops what is kept of the answer before. An answer can be as
// large as a message, and is not looked at again.
func (w *work) nextAnswer() {
	w.sigs.forget()
	w.hashes.forget()
}

// evidenceRef names a value in the map of [Evidence] for rrtype.
type evidenceRef struct {
	rrtype     uint16
	key, value string
}

// addEvidence appends value to the list under key in the map of e for
// rrtype (DNSKEY, DS or RRSIG), unless the list already holds it. An
// evidence list stands for an RRset, which never holds the same record
// twice (RFC 2181 §5), but the walk sees the same record more than once:
// each alias hop walks again from the root, and two answers can carry the
// same NSEC / NSEC3 and its RRSIG. UF-011.
func (w *work) addEvidence(e *Evidence, rrtype uint16, key, value string) {
	ref := evidenceRef{rrtype, key, value}
	if _, seen := w.evidence[ref]; seen {
		return
	}
	w.evidence[ref] = struct{}{}
	into := e.RRSIGs
	switch rrtype {
	case types.TypeDNSKEY:
		into = e.DNSKEYs
	case types.TypeDS:
		into = e.DSes
	}
	into[key] = append(into[key], value)
}
