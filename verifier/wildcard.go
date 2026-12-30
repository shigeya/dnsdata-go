package verifier

import (
	"fmt"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
)

// provenWildcard checks the verified (owner, rrtype) rrset of z, the
// zone named zoneName, for wildcard synthesis. It returns (nil, nil) for
// an rrset that was not synthesised, the proven [WildcardInfo] for one
// that was, a Bogus outcome ([CodeWildcardProofMissing]) when the
// next-closer name is not proven absent (RFC 4035 §5.3.4), and an
// Insecure one ([CodeOptOut]) when it is in an Opt-Out span (RFC 5155
// §9.2). The terminal answer and each alias hop go through it.
//
// sigs, the checks made of the rrset, go to the zone's step of
// result.Chain, except when the outcome is Insecure: as at a delegation,
// the chain ends above the data that was not authenticated.
func (v *Verifier) provenWildcard(z *dnssec.Zone, zoneName, owner string, rrtype uint16, sigs []SigCheck, result *Result) (*WildcardInfo, *hopOutcome) {
	wc, failed := v.checkWildcard(z, zoneName, owner, rrtype, result.work)
	if failed == nil || failed.Verdict != VerdictInsecure {
		v.addZoneSigs(result, zoneName, sigs)
	}
	return wc, failed
}

// checkWildcard is provenWildcard without the steps of the chain. The DS
// rrset of a delegation goes through it too.
func (v *Verifier) checkWildcard(z *dnssec.Zone, zoneName, owner string, rrtype uint16, w *work) (*WildcardInfo, *hopOutcome) {
	wc := detectWildcard(w.sigs.verified(z, zoneName, owner, rrtype), owner)
	if wc == nil {
		return nil, nil
	}
	proven, reason, span := v.proveQnameNonExistence(z, zoneName, wc.NextCloser, w)
	if span != nil {
		return nil, span.outcome()
	}
	if !proven {
		return nil, bogusOutcome(zoneName,
			fmt.Sprintf("wildcard synthesis at %s lacks non-existence proof for %s", wc.Source, wc.NextCloser),
			CodeWildcardProofMissing)
	}
	wc.ProofReason = reason
	return wc, nil
}

// detectWildcard reports whether the rrset at qname that verified lists the
// RRSIGs of was produced by wildcard expansion, by comparing their Labels
// field with the one of an RRSIG made at qname itself ([signedLabels],
// RFC 4035 §5.3.2). verified holds only RRSIGs by the zone that verify: the
// Labels field of any other is not authenticated.
//
// Of several, the largest Labels field decides. One equal to that of
// qname signs the rrset at qname itself; otherwise a wildcard with
// more labels exists only below a name that rules out one with fewer.
//
// Returns nil when no synthesis is detectable. Returns a populated
// [WildcardInfo] (still without ProofReason) when synthesis is
// observed; the caller is expected to verify non-existence of the
// next-closer name before promoting it to Result.
func detectWildcard(verified []signedRR, qname string) *WildcardInfo {
	labels := -1
	for _, s := range verified {
		labels = max(labels, int(s.sig.Labels))
	}
	if labels < 0 || labels >= signedLabels(qname) {
		return nil
	}
	closest := dnssec.LastNLabels(qname, labels)
	return &WildcardInfo{
		Source:          wildcardAt(closest),
		ClosestEncloser: closest,
		NextCloser:      dnssec.LastNLabels(qname, labels+1),
	}
}

// signedLabels is the Labels field of an RRSIG made at owner itself: its
// label count, without the root and without a leading asterisk label
// (RFC 4034 §3.1.3).
func signedLabels(owner string) int {
	labels := canonLabelsTrim(owner)
	if len(labels) > 0 && labels[0] == "*" {
		return len(labels) - 1
	}
	return len(labels)
}

// proveQnameNonExistence proves that nextCloser does not exist as a
// signed name in z. RFC 4035 §5.3.4 requires this proof to accompany
// any wildcard-synthesised positive answer; without it an attacker
// could replay the wildcard rrset for a name that actually has its
// own rrset.
//
// Two proof shapes are accepted, each signed under the keys of z, the
// zone named zoneName, by an RRSIG whose signer is zoneName:
//
//   - An NSEC whose range covers nextCloser and whose next name is not
//     below it: one that is shows nextCloser to be an empty non-terminal,
//     a name that exists (RFC 4592 §2.2.2).
//   - An NSEC3 whose range covers H(nextCloser); an empty non-terminal
//     has an NSEC3 of its own (RFC 5155 §7.1). With the Opt-Out flag it
//     does not rule out an unsigned delegation there, and span is set.
//
// Returns (true, reason, span) on success, (false, "", nil) otherwise.
func (v *Verifier) proveQnameNonExistence(z *dnssec.Zone, zoneName, nextCloser string, w *work) (proven bool, reason string, span *optOutSpan) {
	// NSEC first.
	for _, c := range nsecHandlers(z, nextCloser) {
		if c.covers(zoneName, nextCloser) && !c.showsEmptyNonTerminal(nextCloser) &&
			w.sigs.verifiesIn(z, zoneName, c.owner, types.TypeNSEC) {
			return true, fmt.Sprintf("NSEC at %s covers next-closer %s", c.owner, nextCloser), nil
		}
	}
	// NSEC3.
	if c := v.findCoveringNSEC3(z, zoneName, w.hashes.nsec3sOf(z, zoneName), nextCloser, w); c != nil {
		return true, fmt.Sprintf("NSEC3 at %s covers hash of next-closer %s", c.owner, nextCloser), c.optOutSpan(nextCloser)
	}
	return false, "", nil
}
