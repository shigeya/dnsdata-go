package verifier

import (
	"bytes"
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/internal/dnsname"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/zone"
)

// proveNoDS attempts to prove from parent that no DS record exists for
// childName. The proof comes from NSEC or NSEC3 records that the
// resolver previously deposited into parent (RFC 4035 §5.4 for NSEC;
// RFC 5155 §8.9 for NSEC3).
//
// On success code is the reason code of the Insecure delegation
// ([CodeNoDS], or [CodeOptOut] for an Opt-Out NSEC3) and reason a
// short human-readable label suitable for diagnostic output. On
// failure (either no proof was present or a candidate proof failed
// signature verification) code is empty and reason explains why.
//
// The function never returns an error: signature verification
// failures cause this individual candidate proof to be skipped, and an
// empty code is the safe / conservative outcome ("we can't make any
// Insecure claim, fall back to existing behaviour").
//
// parentName is the name of parent, the signer the proof's RRSIGs must
// name ([sigChecker.verifiesIn]).
func (v *Verifier) proveNoDS(parent *dnssec.Zone, parentName, childName string, w *work) (code, reason string) {
	if proven, why := v.proveNoDSWithNSEC(parent, parentName, childName, w); proven {
		return CodeNoDS, why
	}
	if code, why := v.proveNoDSWithNSEC3(parent, parentName, childName, w); code != "" {
		return code, why
	}
	return "", "no NSEC/NSEC3 records prove no-DS for " + childName
}

// proveNoDSWithNSEC searches parent for a single NSEC RR whose owner
// matches childName AND whose bitmap has the no-DS shape (NS without
// DS, SOA or CNAME). That NSEC must verify against the parent's keys.
func (v *Verifier) proveNoDSWithNSEC(parent *dnssec.Zone, parentName, childName string, w *work) (bool, string) {
	for _, rr := range parent.FindRRSet(childName, types.TypeNSEC) {
		nsec, ok := parent.Handler(rr).(*dnssec.NSEC)
		if !ok || !nsec.ProvesNoDS() || !w.sigs.verifiesIn(parent, parentName, rr.Label, types.TypeNSEC) {
			continue
		}
		return true, fmt.Sprintf("NSEC at %s asserts NS without DS", rr.Label)
	}
	return false, ""
}

// proveNoDSWithNSEC3 searches parent for either:
//
//   - A matching NSEC3 whose owner-hash equals H(childName) and whose
//     bitmap has the no-DS shape; or
//   - A closest encloser proof for childName in which the NSEC3 covering
//     the next closer name has the opt-out flag set (RFC 5155 §8.6,
//     §8.9). An NSEC3 that covers H(childName) is no proof by itself:
//     childName may be below a signed delegation.
//
// The first NSEC3PARAM in parent supplies the hash parameters. If no
// NSEC3PARAM is present, every NSEC3 in parent is tried with its own
// (algorithm, iterations, salt).
//
// The code is [CodeNoDS] for a matching denial and [CodeOptOut] for an
// Opt-Out span, empty when neither is proven.
func (v *Verifier) proveNoDSWithNSEC3(parent *dnssec.Zone, parentName, childName string, w *work) (code, reason string) {
	nsec3s := w.hashes.nsec3sOf(parent, parentName)

	// Matching denial: owner-hash == hash(childName).
	for _, c := range nsec3s.matching(childName) {
		if !c.h.ProvesNoDS() || !w.sigs.verifiesIn(parent, parentName, c.owner, types.TypeNSEC3) {
			continue
		}
		return CodeNoDS, fmt.Sprintf("NSEC3 at %s (matching hash) asserts NS without DS", c.owner)
	}

	// Next closer name in an opt-out span.
	if proof, ok := v.closestEncloserProofNSEC3(parent, parentName, nsec3s, childName, w); ok && proof.span != nil {
		return CodeOptOut, proof.span.reason()
	}
	return "", ""
}

// optOutSpan is an Opt-Out NSEC3 covering the next closer name of a
// proof. An unsigned delegation may be there, so what the proof is for
// is not Secure (RFC 5155 §6, §9.2).
type optOutSpan struct {
	owner      string // the NSEC3
	nextCloser string // the name it covers
}

func (s *optOutSpan) reason() string {
	return fmt.Sprintf("NSEC3 at %s opt-out covers hash of %s", s.owner, s.nextCloser)
}

// outcome is the Insecure hop outcome for a name in s.
func (s *optOutSpan) outcome() *hopOutcome {
	return &hopOutcome{
		Verdict:        VerdictInsecure,
		InsecureAt:     s.nextCloser,
		InsecureReason: s.reason(),
		ReasonCode:     CodeOptOut,
	}
}

// typeBitmap is the type list of an NSEC or NSEC3 record.
type typeBitmap interface {
	CoversType(t uint16) bool
}

// isDelegation reports whether n, a record of the zone named zoneName
// with the (original) owner name owner, is at a delegation point: NS
// without SOA, and not at the zone's own apex (an "ancestor delegation"
// record, RFC 6840 §4.1).
func isDelegation(n typeBitmap, zoneName, owner string) bool {
	return n.CoversType(types.TypeNS) && !n.CoversType(types.TypeSOA) &&
		!dnssec.EqualCanonicalNames(owner, zoneName)
}

// deniesBelow reports whether n can take part in denying names below
// owner: not at a delegation point, whose child zone holds them, nor at a
// DNAME, which redirects them (RFC 6840 §4.1, RFC 5155 §8.3).
func deniesBelow(n typeBitmap, zoneName, owner string) bool {
	return !n.CoversType(types.TypeDNAME) && !isDelegation(n, zoneName, owner)
}

// enclosesNames reports whether n, an NSEC3 matching a name, can be the one
// of a closest encloser: neither with DNAME, nor with NS and without SOA
// (RFC 5155 §8.3). Unlike [deniesBelow] that holds at the apex as well, where
// the SOA has to be.
func enclosesNames(n typeBitmap) bool {
	return !n.CoversType(types.TypeDNAME) && (!n.CoversType(types.TypeNS) || n.CoversType(types.TypeSOA))
}

// deniesTypeAt reports whether n can deny qtype at owner. At a zone cut
// the DS belongs to the parent and every other type to the child, so the
// parent's record denies the DS only (RFC 6840 §4.1) and the one at a
// zone's own apex all but the DS (RFC 4035 §5.2). The root has no parent.
func deniesTypeAt(n typeBitmap, zoneName, owner string, qtype uint16) bool {
	if qtype != types.TypeDS {
		return !isDelegation(n, zoneName, owner)
	}
	isApex := n.CoversType(types.TypeSOA) || dnssec.EqualCanonicalNames(owner, zoneName)
	return !isApex || dnssec.LabelCount(owner) == 0
}

// isQTypeOrMeta reports whether t is in the range set aside for QTYPEs and
// Meta-TYPEs, such as * (RFC 6895 §3.1). A type bitmap never lists one
// (RFC 4034 §4.1.2), so its absence there says nothing about the data at
// the name (RFC 6840 §4.2).
func isQTypeOrMeta(t uint16) bool {
	const first, last = 128, 255
	return first <= t && t <= last
}

// nsecCandidate pairs an NSEC handler with its owner name so the
// caller does not have to re-derive Label() from the record list.
type nsecCandidate struct {
	owner string
	nsec  *dnssec.NSEC
}

// covers reports whether c, a record of the zone named zoneName, proves
// that no RRset is at name: name is in its range, and not below an owner
// whose subdomains c says nothing about ([deniesBelow]).
func (c nsecCandidate) covers(zoneName, name string) bool {
	return c.nsec.CoversName(c.owner, name) &&
		(deniesBelow(c.nsec, zoneName, c.owner) || !isStrictSubdomain(name, c.owner))
}

// deniesType reports whether c, a record of the zone named zoneName, is
// at name and proves that qtype is not. It proves so for no QTYPE or
// Meta-TYPE: a name with an NSEC has records.
func (c nsecCandidate) deniesType(zoneName, name string, qtype uint16) bool {
	return !isQTypeOrMeta(qtype) && c.nsec.MatchesName(c.owner, name) &&
		c.nsec.ProvesNoData(qtype) && deniesTypeAt(c.nsec, zoneName, name, qtype)
}

// showsEmptyNonTerminal reports whether c, which covers name, proves it to
// be an empty non-terminal, a name that exists without records: its next
// name is below it (RFC 4592 §2.2.2).
func (c nsecCandidate) showsEmptyNonTerminal(name string) bool {
	return isStrictSubdomain(c.nsec.NextDomain, name)
}

// denialRecords returns the records of rrtype in z, by owner name and RDATA.
// Which of several records a proof takes, where a zone has signed ones that
// contradict each other, must not depend on the order they came in (UF-073).
func denialRecords(z *dnssec.Zone, rrtype uint16) []*zone.ResourceRecord {
	type keyed struct {
		owner string
		rdata []byte
		rr    *zone.ResourceRecord
	}
	var found []keyed
	for _, rr := range z.AllRecords() {
		if rr.Type != rrtype {
			continue
		}
		rdata, err := signedRData(z, rr)
		if err != nil {
			continue // no signature over it verifies
		}
		found = append(found, keyed{dnsname.Canonical(rr.Label), rdata, rr})
	}
	slices.SortFunc(found, func(a, b keyed) int {
		return cmp.Or(strings.Compare(a.owner, b.owner), bytes.Compare(a.rdata, b.rdata), strings.Compare(a.rr.Label, b.rr.Label))
	})
	out := make([]*zone.ResourceRecord, len(found))
	for i, f := range found {
		out[i] = f.rr
	}
	return out
}

// nsecHandlers returns every NSEC RR in z, in the order of [denialRecords],
// each with its owner name.
func nsecHandlers(z *dnssec.Zone) []nsecCandidate {
	var out []nsecCandidate
	for _, rr := range denialRecords(z, types.TypeNSEC) {
		h, ok := z.Handler(rr).(*dnssec.NSEC)
		if !ok {
			continue
		}
		out = append(out, nsecCandidate{owner: rr.Label, nsec: h})
	}
	return out
}

// nsec3Candidate carries an NSEC3 handler plus its owner name and the
// pre-decoded owner-hash bytes.
type nsec3Candidate struct {
	owner     string
	ownerHash []byte
	h         *dnssec.NSEC3
}

// deniesType reports whether c, a record of the zone named zoneName
// already known to match H(name), proves that qtype is not at name. A
// QTYPE or Meta-TYPE is denied only by an empty bitmap, that of an empty
// non-terminal.
func (c nsec3Candidate) deniesType(zoneName, name string, qtype uint16) bool {
	if isQTypeOrMeta(qtype) && len(c.h.CoveredTypes) > 0 {
		return false
	}
	return c.h.ProvesNoData(qtype) && deniesTypeAt(c.h, zoneName, name, qtype)
}

// optOutSpan returns the span c, known to cover H(nextCloser), stands
// for when it has the Opt-Out flag, otherwise nil.
func (c nsec3Candidate) optOutSpan(nextCloser string) *optOutSpan {
	if !c.h.HasOptOut() {
		return nil
	}
	return &optOutSpan{owner: c.owner, nextCloser: nextCloser}
}

// maxNSEC3Flags is the largest Flags value defined: Opt-Out alone.
const maxNSEC3Flags = 1

// maxNSEC3Iterations is the largest Iterations value of an NSEC3 that is
// used in a proof. Each hash of a name costs that many rounds, and names
// are hashed before a signature is checked, so a response must not choose
// it freely (RFC 9276 §3.2; zones should use 0, §3.1). How many hashes are
// computed is limited by [maxNSEC3Hashes].
const maxNSEC3Iterations = 50

// nsec3HashSHA1 is the only NSEC3 hash algorithm defined (RFC 5155 §11).
const nsec3HashSHA1 = 1

// nsec3HashOctets is the size of a SHA-1 hash, and nsec3HashLetters that of
// the label it is written as in base32hex (RFC 5155 §1.3).
const (
	nsec3HashOctets  = 20
	nsec3HashLetters = 32
)

// nsec3OwnerHash returns the hash that the first label of owner is, the
// owner of an NSEC3 of the zone named zoneName: one label, of a whole hash,
// below the apex (RFC 5155 §3, §8.3). ok is false for any other name.
func nsec3OwnerHash(owner, zoneName string) (hash []byte, ok bool) {
	labels := canonLabelsTrim(owner)
	if len(labels) != labelCount(zoneName)+1 || len(labels[0]) != nsec3HashLetters || !isStrictSubdomain(owner, zoneName) {
		return nil, false
	}
	hash, err := dnssec.OwnerHashFromName(owner)
	return hash, err == nil && len(hash) == nsec3HashOctets
}

// nsec3Handlers walks z, an answer of the zone named zoneName, and returns
// every NSEC3 record, in the order of [denialRecords], with its decoded
// owner-hash. Records whose owner is not
// that of an NSEC3 of the zone, or whose next hash is not a whole one, are
// silently skipped (they cannot participate in proofs, UF-072), and
// so are those with an unknown hash algorithm or flag (RFC 5155 §8.1,
// §8.2) or more iterations than [maxNSEC3Iterations].
func nsec3Handlers(z *dnssec.Zone, zoneName string) []nsec3Candidate {
	var out []nsec3Candidate
	for _, rr := range denialRecords(z, types.TypeNSEC3) {
		h, ok := z.Handler(rr).(*dnssec.NSEC3)
		if !ok || h.HashAlgorithm != nsec3HashSHA1 || h.Flags > maxNSEC3Flags || h.Iterations > maxNSEC3Iterations {
			continue
		}
		ownerHash, ok := nsec3OwnerHash(rr.Label, zoneName)
		if !ok || len(h.NextHashedOwner) != nsec3HashOctets {
			continue
		}
		out = append(out, nsec3Candidate{owner: rr.Label, ownerHash: ownerHash, h: h})
	}
	return out
}
