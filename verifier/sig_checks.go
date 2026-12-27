package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/internal/dnsname"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/wire"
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
// a name, and the most when it follows [MaxAliasHops] aliases: some 130 with
// every RRset signed four times (two algorithms, and a key of each being
// replaced). With names of the most labels, each with an NSEC3 of its own,
// it is 1,240, or 2,442 with every RRset signed twice, and 2,936 when the
// server also signs each answer anew.
const maxSigChecks = 3000

// sigCheckOctets is how much of an RRset, in the form that is signed, counts
// as one check: each hashes all of it. So does finding the checks made of it
// before, which counts what is beyond the first of these units in each answer
// that carries the RRset. Few RRsets are larger, but one whose names were
// compressed can be some 30 times the message it came in.
const sigCheckOctets = 1 << 16

// sigChecker makes the signature checks of one Validate call, up to
// [maxSigChecks]. The checks of an RRset are counted before any is made, and
// a signature over the same RRset under the same keys is checked once,
// however many answers carry it. Past the limit it is exhausted: nothing
// verifies, and the verdict is Bogus whatever has verified before
// ([sigChecker.outcome]).
type sigChecker struct {
	used      int
	exhausted bool
	newZone   func() *dnssec.Zone
	keys      map[string]zoneKeys       // by canonical zone name
	checked   map[checkRef]checkedRRSet // the RRsets of the answer at hand
	made      map[checkName]checkOutcome
	unnamed   int // how many contents have no name, see contentID
}

// zoneKeys are the keys that may sign the data of a zone.
type zoneKeys struct {
	id      string                            // names their content
	trusted []*dnssec.DNSKey                  // those that may sign the DNSKEY RRset
	byTag   map[keyTag][]*zone.ResourceRecord // the DNSKEY RRset, once it has verified
}

type keyTag struct {
	tag       uint16
	algorithm uint8
}

// checkRef refers to an RRset of a zone, to be checked in mode.
type checkRef struct {
	zone   *dnssec.Zone
	owner  string // canonical
	rrtype uint16
	mode   dnssec.KeyVerifyMode
}

// checkedRRSet is the outcome of the checks of an RRset.
type checkedRRSet struct {
	results  []dnssec.SigResult
	verified []*dnssec.RRSig
}

// checkName names the check of one RRSIG by content: covered is the RRset
// and the keys.
type checkName struct{ covered, sig string }

type checkOutcome struct {
	status dnssec.SigStatus
	err    error
}

func newSigChecker(newZone func() *dnssec.Zone) *sigChecker {
	return &sigChecker{
		newZone: newZone,
		keys:    map[string]zoneKeys{},
		checked: map[checkRef]checkedRRSet{},
		made:    map[checkName]checkOutcome{},
	}
}

// trust sets the keys that may sign the DNSKEY RRset of the zone named name,
// for a check in [dnssec.KeyModeKSK].
func (s *sigChecker) trust(name string, ksks []*dnssec.DNSKey) {
	rdatas := make([][]byte, 0, len(ksks))
	for _, k := range ksks {
		var b wire.Builder
		if err := k.WireBody(&b); err != nil {
			break
		}
		rdatas = append(rdatas, b.Clone())
	}
	s.keys[dnsname.Canonical(name)] = zoneKeys{id: s.contentID(name, rdatas, len(rdatas) == len(ksks)), trusted: ksks}
}

// setKeys sets the keys of the zone named name: the DNSKEY RRset there in
// z, which has verified.
func (s *sigChecker) setKeys(z *dnssec.Zone, name string) {
	rrset := z.FindRRSet(name, types.TypeDNSKEY)
	content, all := contentOf(z, rrset)
	keys := zoneKeys{id: s.contentID(name, content, all), byTag: map[keyTag][]*zone.ResourceRecord{}}
	for _, rr := range rrset {
		if k, ok := z.Handler(rr).(*dnssec.DNSKey); ok {
			tag := keyTag{k.KeyTag, k.Algorithm}
			keys.byTag[tag] = append(keys.byTag[tag], rr)
		}
	}
	s.keys[dnsname.Canonical(name)] = keys
}

// classOctets is the size of the class in front of what contentOf returns.
const classOctets = 2

// contentOf returns the class and the RDATA octets of each record of rrset. It
// stops at one that cannot be encoded, and then reports false.
func contentOf(z *dnssec.Zone, rrset []*zone.ResourceRecord) ([][]byte, bool) {
	out := make([][]byte, 0, len(rrset))
	for _, rr := range rrset {
		rdata, err := signedRData(z, rr)
		if err != nil || rdata == nil {
			return out, false
		}
		out = append(out, append(binary.BigEndian.AppendUint16(nil, rr.Class), rdata...))
	}
	return out, true
}

// contentID names the set of parts at owner. The order of the parts and
// repeated ones make no difference. When they are not all, the name is one
// that no other set has.
func (s *sigChecker) contentID(owner string, parts [][]byte, all bool) string {
	if !all {
		s.unnamed++
		return fmt.Sprintf("unnamed %d", s.unnamed)
	}
	parts = slices.Clone(parts)
	slices.SortFunc(parts, bytes.Compare)
	parts = slices.CompactFunc(parts, bytes.Equal)
	h := sha256.New()
	for _, part := range slices.Insert(parts, 0, []byte(dnsname.Canonical(owner))) {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(part))))
		h.Write(part)
	}
	return string(h.Sum(nil))
}

// check checks every RRSIG by zoneName over the (owner, rrtype) RRset of z,
// an answer of the zone of that name, whose keys have been set.
func (s *sigChecker) check(z *dnssec.Zone, zoneName, owner string, rrtype uint16, mode dnssec.KeyVerifyMode) checkedRRSet {
	if s.exhausted {
		return checkedRRSet{}
	}
	ref := checkRef{z, dnsname.Canonical(owner), rrtype, mode}
	if c, seen := s.checked[ref]; seen {
		return c
	}
	sigs := rrsigsOver(z, owner, rrtype, zoneName)
	names, cost := s.namesOf(ref, zoneName, sigs)
	if !s.makeChecks(ref, zoneName, sigs, names, cost) {
		return checkedRRSet{}
	}
	var c checkedRRSet
	for i, sig := range sigs {
		o, made := s.made[names[i]]
		if !made { // the zero status is SigVerified
			o = checkOutcome{status: dnssec.SigInvalid}
		}
		c.results = append(c.results, dnssec.SigResult{RRSig: sig.sig, Status: o.status, Err: o.err})
		if o.status == dnssec.SigVerified && o.err == nil {
			c.verified = append(c.verified, sig.sig)
		}
	}
	s.checked[ref] = c
	return c
}

// namesOf returns the name of the check of each of sigs over the RRset ref,
// and what each of them counts.
func (s *sigChecker) namesOf(ref checkRef, zoneName string, sigs []signedRR) ([]checkName, int) {
	if len(sigs) == 0 {
		return nil, 0
	}
	content, all := contentOf(ref.zone, ref.zone.FindRRSet(ref.owner, ref.rrtype))
	covered := fmt.Sprintf("%d %d %q %q", ref.mode, ref.rrtype, s.keys[dnsname.Canonical(zoneName)].id,
		s.contentID(ref.owner, content, all))
	out := make([]checkName, len(sigs))
	for i, sig := range sigs {
		out[i] = checkName{covered, sig.sig.ValueString()}
	}
	return out, costOf(ref, content)
}

// costOf returns what each check over the RRset ref, with that content,
// counts, by the size of its records in the form that is signed (RFC 4034
// §3.1.8.1). One that cannot be encoded gets no check as far as a signature,
// but what was encoded of it counts as well.
func costOf(ref checkRef, content [][]byte) int {
	const (
		fixedOctets   = 10  // type, class, original TTL and RDLENGTH
		maxNameOctets = 255 // RFC 1035 §2.3.4
	)
	ownerOctets := maxNameOctets
	if owner, err := wire.DomainNameToWire(ref.owner); err == nil {
		ownerOctets = len(owner)
	}
	octets := 0
	for _, part := range content {
		octets += ownerOctets + fixedOctets + len(part) - classOctets
	}
	return max(1, (octets+sigCheckOctets-1)/sigCheckOctets)
}

// makeChecks makes the checks names, of sigs over the RRset ref, but for
// those made before. Each counts cost for every key it may need, and the
// RRset itself, which was hashed to name them, cost - 1 if they count less.
// It returns false, having made none, when that is more than is left.
func (s *sigChecker) makeChecks(ref checkRef, zoneName string, sigs []signedRR, names []checkName, cost int) bool {
	keys := s.keys[dnsname.Canonical(zoneName)]
	// What the checks are made of, and nothing else of the answer.
	z := s.newZone()
	var todo []checkName
	isTodo := map[checkName]struct{}{}
	before := s.used
	for i, name := range names {
		if _, made := s.made[name]; made {
			continue
		}
		if _, twice := isTodo[name]; twice {
			continue
		}
		if !s.take(max(1, keys.candidates(ref, zoneName, sigs[i].sig)*cost)) {
			return false
		}
		isTodo[name] = struct{}{}
		todo = append(todo, name)
		z.AddRR(sigs[i].rr)
	}
	if rest := cost - 1 - (s.used - before); rest > 0 && !s.take(rest) {
		return false
	}
	if len(todo) == 0 {
		return true
	}
	for _, rr := range ref.zone.FindRRSet(ref.owner, ref.rrtype) {
		z.AddRR(rr)
	}
	keys.addTo(z, ref, zoneName, sigs)
	for _, r := range z.CheckRRSet(ref.owner, ref.rrtype, ref.mode, zoneName) {
		s.made[checkName{todo[0].covered, r.RRSig.ValueString()}] = checkOutcome{r.Status, r.Err}
	}
	return true
}

// candidates returns how many keys sig, over the RRset ref, may have to be
// tried under.
func (k zoneKeys) candidates(ref checkRef, zoneName string, sig *dnssec.RRSig) int {
	if ref.mode == dnssec.KeyModeKSK {
		return len(ref.zone.FindDNSKeys(zoneName, sig.KeyTag, sig.Algorithm))
	}
	return len(k.byTag[keyTag{sig.KeyTag, sig.Algorithm}])
}

// addTo adds to z the keys that sigs, over the RRset ref, name.
func (k zoneKeys) addTo(z *dnssec.Zone, ref checkRef, zoneName string, sigs []signedRR) {
	for _, key := range k.trusted {
		z.AddTrustedKey(key)
	}
	if ref.rrtype == types.TypeDNSKEY && dnssec.EqualCanonicalNames(ref.owner, zoneName) {
		return // the RRset is that of the keys
	}
	added := map[keyTag]struct{}{}
	for _, sig := range sigs {
		tag := keyTag{sig.sig.KeyTag, sig.sig.Algorithm}
		if _, seen := added[tag]; seen {
			continue
		}
		added[tag] = struct{}{}
		for _, rr := range k.byTag[tag] {
			z.AddRR(rr)
		}
	}
}

// rrsigsOver returns the RRSIGs by signer over the (owner, rrtype) RRset of
// z, with their records.
func rrsigsOver(z *dnssec.Zone, owner string, rrtype uint16, signer string) []signedRR {
	var out []signedRR
	for _, rr := range z.FindRRSet(owner, types.TypeRRSIG) {
		sig, ok := z.Handler(rr).(*dnssec.RRSig)
		if ok && sig.TypeCovered == rrtype && dnssec.EqualCanonicalNames(sig.Signer, signer) {
			out = append(out, signedRR{rr: rr, sig: sig})
		}
	}
	return out
}

// forget drops what is kept of the answer at hand. The checks made of it are
// not made again.
func (s *sigChecker) forget() { clear(s.checked) }

// take counts n checks. It returns false, and s is exhausted, when they are
// more than are left.
func (s *sigChecker) take(n int) bool {
	s.used += n
	s.exhausted = s.exhausted || s.used > maxSigChecks
	return !s.exhausted
}

// verified returns the RRSIGs over the (owner, rrtype) RRset of z, an answer
// of the zone named zoneName, that zoneName made and that verify.
func (s *sigChecker) verified(z *dnssec.Zone, zoneName, owner string, rrtype uint16) []*dnssec.RRSig {
	return s.check(z, zoneName, owner, rrtype, dnssec.KeyModeNone).verified
}

// verifiesIn reports whether the (owner, rrtype) RRset of z, an answer of
// the zone named zoneName, verifies as a record of owner itself: under an
// RRSIG whose signer is zoneName (RFC 4035 §5.3.1) and whose Labels field is
// that of owner. An RRset expanded from a wildcard verifies with a
// smaller one, but an NSEC or NSEC3 then says nothing about owner. A
// check that cannot be carried out counts as not verified.
func (s *sigChecker) verifiesIn(z *dnssec.Zone, zoneName, owner string, rrtype uint16) bool {
	sigs := s.verified(z, zoneName, owner, rrtype)
	if len(sigs) == 0 {
		return false // most records of an answer made to be slow, so before the labels
	}
	labels := signedLabels(owner)
	return slices.ContainsFunc(sigs, func(sig *dnssec.RRSig) bool { return int(sig.Labels) == labels })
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
