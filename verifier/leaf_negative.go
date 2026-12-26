package verifier

import (
	"fmt"
	"strings"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/internal/dnsname"
	"github.com/shigeya/dnsdata-go/types"
)

// proveNoData attempts to prove from zone that no rrset of qtype is
// present at qname although the answer is not NXDOMAIN. Three shapes
// are accepted, for both NSEC and NSEC3:
//
//   - qname exists without qtype (RFC 4035 §5.4, RFC 5155 §8.5);
//   - qname is an empty non-terminal (with NSEC: a covering NSEC whose
//     next name is below qname; with NSEC3 the ENT has its own
//     matching record, so the first shape covers it);
//   - wildcard NODATA: qname does not exist, and the wildcard at its
//     closest encloser exists without qtype (RFC 4035 §3.1.3.4,
//     RFC 5155 §8.7), or is an empty non-terminal itself.
//
// For a QTYPE or Meta-TYPE, which no bitmap lists, only the proofs that
// there are no records at all count ([isQTypeOrMeta]).
//
// On success the returned reason names the NSEC / NSEC3 record(s) that
// produced the proof. Like [Verifier.proveNoDS], every candidate must
// be signature-verified against the keys of z, the zone named zoneName,
// by an RRSIG whose signer is zoneName ([verifiesIn]); a candidate whose
// signature does not verify is silently skipped, never reported as an
// error.
//
// span is set when the proof rests on an Opt-Out NSEC3: the denial is
// then Insecure, not Secure.
func (v *Verifier) proveNoData(z *dnssec.Zone, zoneName, qname string, qtype uint16) (proven bool, reason string, span *optOutSpan) {
	if proven, why := v.proveNoDataWithNSEC(z, zoneName, qname, qtype); proven {
		return true, why, nil
	}
	return v.proveNoDataWithNSEC3(z, zoneName, qname, qtype)
}

// proveNXDomain attempts to prove qname has no records of any type
// (NXDOMAIN). The proof shape requires *two* pieces of evidence:
//
//   - That qname itself has no exact match (an NSEC/NSEC3 covering it).
//   - That no wildcard *.<closest-encloser> exists which could have
//     synthesised an answer for qname (a separate NSEC/NSEC3 either
//     covering the wildcard name or matching it with a bitmap that
//     excludes qtype).
//
// Without the wildcard proof, an attacker controlling a zone with a
// wildcard could lie about NXDOMAIN by suppressing the wildcard
// answer. span is as for [Verifier.proveNoData].
func (v *Verifier) proveNXDomain(z *dnssec.Zone, zoneName, qname string) (proven bool, reason string, span *optOutSpan) {
	if proven, why := v.proveNXDomainWithNSEC(z, zoneName, qname); proven {
		return true, why, nil
	}
	return v.proveNXDomainWithNSEC3(z, zoneName, qname)
}

// --- NSEC ---------------------------------------------------------------

func (v *Verifier) proveNoDataWithNSEC(z *dnssec.Zone, zoneName, qname string, qtype uint16) (bool, string) {
	candidates := nsecHandlers(z, qname)
	if c := findNSEC(z, zoneName, candidates, func(c nsecCandidate) bool {
		return c.deniesType(zoneName, qname, qtype)
	}); c != nil {
		return true, fmt.Sprintf("NSEC at %s asserts qname exists without %s", c.owner, qtypeMnemonic(qtype))
	}

	covering := findNSEC(z, zoneName, candidates, func(c nsecCandidate) bool {
		return c.covers(zoneName, qname)
	})
	if covering == nil {
		return false, ""
	}
	if covering.showsEmptyNonTerminal(qname) {
		return true, fmt.Sprintf("NSEC at %s covers empty non-terminal %s (next name %s is below it)",
			covering.owner, qname, covering.nsec.NextDomain)
	}

	ce := closestEncloserNSEC(qname, covering.owner, covering.nsec.NextDomain)
	if ce == "" {
		return false, ""
	}
	wildcard := wildcardAt(ce)
	match := findNSEC(z, zoneName, candidates, func(c nsecCandidate) bool {
		return c.deniesType(zoneName, wildcard, qtype) ||
			(c.covers(zoneName, wildcard) && c.showsEmptyNonTerminal(wildcard))
	})
	if match == nil {
		return false, ""
	}
	return true, fmt.Sprintf("NSEC at %s covers %s, NSEC at %s asserts wildcard %s exists without %s",
		covering.owner, qname, match.owner, wildcard, qtypeMnemonic(qtype))
}

// proveNXDomainWithNSEC needs a covering NSEC for qname AND a covering
// NSEC for *.<closestEncloser>. The closest encloser is derived from
// the covering NSEC and qname: the longest ancestor of qname that is
// also a suffix of either the NSEC's owner or its NextDomain.
//
// A covering NSEC whose next name is below qname, or below the wildcard,
// proves that name to be an empty non-terminal, and an NSEC matching the
// wildcard proves the wildcard exists; none of them is NXDOMAIN.
func (v *Verifier) proveNXDomainWithNSEC(z *dnssec.Zone, zoneName, qname string) (bool, string) {
	candidates := nsecHandlers(z, qname)

	covering := findNSEC(z, zoneName, candidates, func(c nsecCandidate) bool {
		return c.covers(zoneName, qname)
	})
	if covering == nil || covering.showsEmptyNonTerminal(qname) {
		return false, ""
	}

	// Both endpoints of the covering NSEC exist in the zone, so any
	// common ancestor with qname is also a name that exists.
	ce := closestEncloserNSEC(qname, covering.owner, covering.nsec.NextDomain)
	if ce == "" || dnssec.EqualCanonicalNames(ce, qname) {
		return false, ""
	}
	wildcard := wildcardAt(ce)

	denial := findNSEC(z, zoneName, candidates, func(c nsecCandidate) bool {
		return c.covers(zoneName, wildcard) && !c.showsEmptyNonTerminal(wildcard)
	})
	if denial == nil {
		return false, ""
	}
	return true, fmt.Sprintf("NSEC at %s covers %s, NSEC at %s denies wildcard %s",
		covering.owner, qname, denial.owner, wildcard)
}

// findNSEC returns the first candidate that satisfies pred and whose
// signature verifies under the keys of z, the zone named zoneName, or
// nil.
func findNSEC(z *dnssec.Zone, zoneName string, candidates []nsecCandidate, pred func(nsecCandidate) bool) *nsecCandidate {
	for i := range candidates {
		c := &candidates[i]
		if pred(*c) && verifiesIn(z, zoneName, c.owner, types.TypeNSEC) {
			return c
		}
	}
	return nil
}

// closestEncloserNSEC returns the longest name that is a suffix of
// qname AND a suffix of at least one of {owner, next}. Returns "" if
// no common ancestor exists (qname disjoint from the NSEC's range
// owners, which would itself indicate the response is inconsistent).
func closestEncloserNSEC(qname, owner, next string) string {
	cands := []string{owner, next}
	best := ""
	for _, c := range cands {
		anc := longestCommonAncestor(qname, c)
		if labelCount(anc) > labelCount(best) {
			best = anc
		}
	}
	return best
}

// --- NSEC3 --------------------------------------------------------------

func (v *Verifier) proveNoDataWithNSEC3(z *dnssec.Zone, zoneName, qname string, qtype uint16) (bool, string, *optOutSpan) {
	candidates := nsec3Handlers(z)
	for _, c := range candidates {
		target, err := dnssec.ComputeNSEC3Hash(qname, c.h.HashAlgorithm, c.h.Iterations, c.h.Salt)
		if err != nil {
			continue
		}
		if !bytesEqual(target, c.ownerHash) {
			continue
		}
		if !c.deniesType(zoneName, qname, qtype) || !verifiesIn(z, zoneName, c.owner, types.TypeNSEC3) {
			continue
		}
		return true, fmt.Sprintf("NSEC3 at %s asserts qname exists without %s", c.owner, qtypeMnemonic(qtype)), nil
	}

	// Wildcard NODATA (RFC 5155 §8.7): closest-encloser proof plus an
	// NSEC3 matching *.<ce> whose bitmap lacks qtype.
	proof, ok := v.closestEncloserProofNSEC3(z, zoneName, candidates, qname)
	if !ok {
		return false, "", nil
	}
	wildcard := wildcardAt(proof.ce)
	for _, c := range candidates {
		if !v.nsec3Matches(z, zoneName, c, wildcard) || !c.deniesType(zoneName, wildcard, qtype) {
			continue
		}
		return true, fmt.Sprintf("%s; NSEC3 at %s asserts wildcard %s exists without %s",
			proof, c.owner, wildcard, qtypeMnemonic(qtype)), proof.span
	}
	return false, "", nil
}

// proveNXDomainWithNSEC3 implements the three-NSEC3 closest-encloser
// proof of RFC 5155 §8.4: closest-encloser match, next-closer cover,
// and wildcard cover.
func (v *Verifier) proveNXDomainWithNSEC3(z *dnssec.Zone, zoneName, qname string) (bool, string, *optOutSpan) {
	candidates := nsec3Handlers(z)
	proof, ok := v.closestEncloserProofNSEC3(z, zoneName, candidates, qname)
	if !ok {
		return false, "", nil
	}

	// wildcard: "*." + ce. Must be covered by some NSEC3.
	wildcard := wildcardAt(proof.ce)
	denial := v.findCoveringNSEC3(z, zoneName, candidates, wildcard)
	if denial == nil {
		return false, "", nil
	}
	return true, fmt.Sprintf("%s; %s covers wildcard %s", proof, denial.owner, wildcard), proof.span
}

// nsec3CEProof is a verified RFC 5155 §8.3 closest-encloser proof.
type nsec3CEProof struct {
	ce, ceOwner string      // closest encloser and the NSEC3 matching it
	nc, ncOwner string      // next closer name and the NSEC3 covering it
	span        *optOutSpan // set when that NSEC3 has the Opt-Out flag
}

func (p nsec3CEProof) String() string {
	return fmt.Sprintf("NSEC3 at %s matches closest encloser %s; %s covers next-closer %s",
		p.ceOwner, p.ce, p.ncOwner, p.nc)
}

// closestEncloserProofNSEC3 finds the closest encloser of qname (the
// longest proper ancestor with a matching NSEC3) and an NSEC3 covering
// the next closer name. ok is false when qname itself matches (not a
// non-existence case), when the closest encloser is a delegation point or
// a DNAME owner ([deniesBelow]), or when either half of the proof is
// missing.
func (v *Verifier) closestEncloserProofNSEC3(z *dnssec.Zone, zoneName string, candidates []nsec3Candidate, qname string) (nsec3CEProof, bool) {
	var proof nsec3CEProof
	for _, a := range ancestorsOf(qname) {
		for _, c := range candidates {
			if !v.nsec3Matches(z, zoneName, c, a) {
				continue
			}
			if !deniesBelow(c.h, zoneName, a) {
				return proof, false
			}
			proof.ce, proof.ceOwner = a, c.owner
			break
		}
		if proof.ce != "" {
			break
		}
	}
	if proof.ce == "" || dnssec.EqualCanonicalNames(proof.ce, qname) {
		return proof, false
	}
	proof.nc = nextCloserName(qname, proof.ce)
	if proof.nc == "" {
		return proof, false
	}
	cover := v.findCoveringNSEC3(z, zoneName, candidates, proof.nc)
	if cover == nil {
		return proof, false
	}
	proof.ncOwner = cover.owner
	proof.span = cover.optOutSpan(proof.nc)
	return proof, true
}

// nsec3Matches reports whether c's owner hash equals H(name) under c's
// own parameters and c verifies under the keys of z, the zone named
// zoneName.
func (v *Verifier) nsec3Matches(z *dnssec.Zone, zoneName string, c nsec3Candidate, name string) bool {
	h, err := dnssec.ComputeNSEC3Hash(name, c.h.HashAlgorithm, c.h.Iterations, c.h.Salt)
	if err != nil || !bytesEqual(h, c.ownerHash) {
		return false
	}
	return verifiesIn(z, zoneName, c.owner, types.TypeNSEC3)
}

// findCoveringNSEC3 returns the NSEC3 in cands that has a range covering
// H(target) and verifies under the keys of z, the zone named zoneName, or
// nil. One without the Opt-Out flag, which proves target absent, goes
// before one with it.
func (v *Verifier) findCoveringNSEC3(z *dnssec.Zone, zoneName string, cands []nsec3Candidate, target string) *nsec3Candidate {
	var optOut *nsec3Candidate
	for i := range cands {
		c := &cands[i]
		h, err := dnssec.ComputeNSEC3Hash(target, c.h.HashAlgorithm, c.h.Iterations, c.h.Salt)
		if err != nil || !c.h.CoversHash(c.ownerHash, h) || !verifiesIn(z, zoneName, c.owner, types.TypeNSEC3) {
			continue
		}
		if !c.h.HasOptOut() {
			return c
		}
		if optOut == nil {
			optOut = c
		}
	}
	return optOut
}

// --- name helpers -------------------------------------------------------

// ancestorsOf returns qname's ancestors in canonical descending order:
// longest (qname itself) first, root last. Each entry carries the
// trailing dot.
func ancestorsOf(qname string) []string {
	labels := canonLabelsTrim(qname)
	out := make([]string, 0, len(labels)+1)
	for i := 0; i < len(labels); i++ {
		out = append(out, strings.Join(labels[i:], ".")+".")
	}
	out = append(out, ".")
	return out
}

// nextCloserName returns the ancestor of qname that is one label
// longer than ce. Returns "" if ce is not actually an ancestor of
// qname or if ce already equals qname.
func nextCloserName(qname, ce string) string {
	ancs := ancestorsOf(qname)
	for i, a := range ancs {
		if dnssec.EqualCanonicalNames(a, ce) {
			if i == 0 {
				return ""
			}
			return ancs[i-1]
		}
	}
	return ""
}

// wildcardAt returns the wildcard name directly below ce.
func wildcardAt(ce string) string {
	if ce == "." {
		return "*."
	}
	return "*." + ce
}

// isStrictSubdomain reports whether name is below (not equal to)
// parent.
func isStrictSubdomain(name, parent string) bool {
	nl := canonLabelsTrim(name)
	pl := canonLabelsTrim(parent)
	if len(nl) <= len(pl) {
		return false
	}
	return dnssec.EqualCanonicalNames(longestCommonAncestor(name, parent), parent)
}

// longestCommonAncestor returns the longest name that is a suffix of
// both a and b in canonical form. The empty root "." is the lower
// bound and is returned when no labels match.
func longestCommonAncestor(a, b string) string {
	la := canonLabelsTrim(a)
	lb := canonLabelsTrim(b)
	matched := 0
	for i := 0; i < len(la) && i < len(lb); i++ {
		ai := la[len(la)-1-i]
		bi := lb[len(lb)-1-i]
		if ai != bi {
			break
		}
		matched++
	}
	if matched == 0 {
		return "."
	}
	common := la[len(la)-matched:]
	return strings.Join(common, ".") + "."
}

// canonLabelsTrim returns the labels of name's canonical spelling, left to
// right, without the root's; an escaped dot stays in its label (UF-014).
func canonLabelsTrim(name string) []string {
	return dnsname.Labels(name)
}

// labelCount returns the number of labels in name (root "." is 0).
func labelCount(name string) int {
	return len(canonLabelsTrim(name))
}
