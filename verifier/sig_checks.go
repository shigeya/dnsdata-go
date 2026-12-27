package verifier

import (
	"fmt"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/internal/dnsname"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/zone"
)

// maxSigChecks is the largest number of signature checks made during one
// Validate call. A check is one RRSIG under one DNSKEY with its key tag, or
// an RRSIG without such a key, or one DNSKEY against a DS with its key tag.
// Key tags are not unique (RFC 4034 §8), so a zone can have any number of
// keys that each of its signatures has to be tried under, and the responses
// must not choose the number of checks freely.
//
// The answers of signed zones stay below it. A walk makes some 10 checks for
// a name, and the most when it follows [MaxAliasHops] aliases: some 600 with
// every RRset signed four times (two algorithms, and a key of each being
// replaced), and 1,292 with names of the most labels, each with an NSEC3 of
// its own.
const maxSigChecks = 2000

// rrsetRef names an RRset of one of the zones of a Validate call.
type rrsetRef struct {
	zone   *dnssec.Zone
	owner  string // canonical
	rrtype uint16
}

func refOf(z *dnssec.Zone, owner string, rrtype uint16) rrsetRef {
	return rrsetRef{zone: z, owner: dnsname.Canonical(owner), rrtype: rrtype}
}

// recordRef names a record by its content: two that differ in the TTL are
// the same one (RFC 2181 §5).
type recordRef struct {
	rrset rrsetRef
	class uint16
	value string
}

// sigChecker makes the signature checks of one Validate call, up to
// [maxSigChecks]. The checks of an RRset are counted before any is made,
// and an RRset that did not change is not checked again. Past the limit it
// is exhausted: nothing verifies, and the verdict is Bogus whatever has
// verified before ([sigChecker.outcome]).
type sigChecker struct {
	used      int
	exhausted bool
	placed    map[recordRef]struct{} // the records added to a zone
	version   map[rrsetRef]int       // how many of them are of an RRset, its RRSIGs included
	checked   map[checkRef]checkedRRSet
}

type checkRef struct {
	rrset rrsetRef
	mode  dnssec.KeyVerifyMode
}

// checkedRRSet is the outcome of the checks of an RRset at that version.
type checkedRRSet struct {
	version  int
	results  []dnssec.SigResult
	verified []*dnssec.RRSig
}

func newSigChecker() *sigChecker {
	return &sigChecker{
		placed:  map[recordRef]struct{}{},
		version: map[rrsetRef]int{},
		checked: map[checkRef]checkedRRSet{},
	}
}

// addRR adds rr to z. An RRSIG changes the RRset it covers, and is added
// once: the walk sees the same one in many answers, and each in z is
// checked.
func (s *sigChecker) addRR(z *dnssec.Zone, rr *zone.ResourceRecord) {
	ref := recordRef{rrset: refOf(z, rr.Label, rr.Type), class: rr.Class, value: rr.Value}
	_, seen := s.placed[ref]
	if !seen || rr.Type != types.TypeRRSIG {
		z.AddRR(rr)
	}
	if seen {
		return
	}
	s.placed[ref] = struct{}{}
	changed := ref.rrset
	if sig, ok := z.Handler(rr).(*dnssec.RRSig); ok {
		changed.rrtype = sig.TypeCovered
	}
	s.version[changed]++
}

// check checks every RRSIG by zoneName over the (owner, rrtype) RRset of z,
// the zone of that name.
func (s *sigChecker) check(z *dnssec.Zone, zoneName, owner string, rrtype uint16, mode dnssec.KeyVerifyMode) checkedRRSet {
	if s.exhausted {
		return checkedRRSet{}
	}
	ref := checkRef{refOf(z, owner, rrtype), mode}
	version := s.version[ref.rrset]
	if c, seen := s.checked[ref]; seen && c.version == version {
		return c
	}
	for _, sig := range z.FindRRSIGs(owner, rrtype, zoneName) {
		if !s.take(max(1, len(z.FindDNSKeys(sig.Signer, sig.KeyTag, sig.Algorithm)))) {
			return checkedRRSet{}
		}
	}
	c := checkedRRSet{version: version, results: z.CheckRRSet(owner, rrtype, mode, zoneName)}
	for _, r := range c.results {
		if r.Status == dnssec.SigVerified && r.Err == nil {
			c.verified = append(c.verified, r.RRSig)
		}
	}
	s.checked[ref] = c
	return c
}

// take counts n checks. It returns false, and s is exhausted, when they are
// more than are left.
func (s *sigChecker) take(n int) bool {
	s.used += n
	s.exhausted = s.exhausted || s.used > maxSigChecks
	return !s.exhausted
}

// verified returns the RRSIGs over the (owner, rrtype) RRset of z, the zone
// named zoneName, that zoneName made and that verify.
func (s *sigChecker) verified(z *dnssec.Zone, zoneName, owner string, rrtype uint16) []*dnssec.RRSig {
	return s.check(z, zoneName, owner, rrtype, dnssec.KeyModeNone).verified
}

// verifiesIn reports whether the (owner, rrtype) RRset of z, the zone
// named zoneName, verifies as a record of owner itself: under an RRSIG
// whose signer is zoneName (RFC 4035 §5.3.1) and whose Labels field is
// that of owner. An RRset expanded from a wildcard verifies with a
// smaller one, but an NSEC or NSEC3 then says nothing about owner. A
// check that cannot be carried out counts as not verified.
func (s *sigChecker) verifiesIn(z *dnssec.Zone, zoneName, owner string, rrtype uint16) bool {
	labels := signedLabels(owner)
	for _, sig := range s.verified(z, zoneName, owner, rrtype) {
		if int(sig.Labels) == labels {
			return true
		}
	}
	return false
}

// outcome is the Bogus outcome of the hop for qname when s is exhausted,
// otherwise nil. The verdict is neither Secure nor Insecure then: a record
// left unchecked may be the one that decides.
func (s *sigChecker) outcome(qname string) *hopOutcome {
	if !s.exhausted {
		return nil
	}
	return bogusOutcome(qname, fmt.Sprintf("more than %d signature checks", maxSigChecks), CodeSigCheckLimit)
}
