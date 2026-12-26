package verifier

import (
	"fmt"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
)

// provenWildcard checks the verified (owner, rrtype) rrset of z, the
// zone named zoneName, for wildcard synthesis. It returns (nil, nil) for
// an rrset that was not synthesised, the proven [WildcardInfo] for one
// that was, and a Bogus outcome ([CodeWildcardProofMissing]) when the
// next-closer name is not proven absent (RFC 4035 §5.3.4). The terminal
// answer and each alias hop go through it.
func (v *Verifier) provenWildcard(z *dnssec.Zone, zoneName, owner string, rrtype uint16) (*WildcardInfo, *hopOutcome) {
	wc := detectWildcard(z, owner, rrtype)
	if wc == nil {
		return nil, nil
	}
	proven, reason := v.proveQnameNonExistence(z, zoneName, wc.NextCloser)
	if !proven {
		return nil, bogusOutcome(zoneName,
			fmt.Sprintf("wildcard synthesis at %s lacks non-existence proof for %s", wc.Source, wc.NextCloser),
			CodeWildcardProofMissing)
	}
	wc.ProofReason = reason
	return wc, nil
}

// detectWildcard reports whether the (qname, qtype) rrset in z was
// produced by wildcard expansion, by comparing the covering RRSIG's
// Labels field with qname's label count (RFC 4034 §3.1.3,
// RFC 4035 §5.3.2).
//
// Returns nil when no synthesis is detectable. Returns a populated
// [WildcardInfo] (still without ProofReason) when synthesis is
// observed; the caller is expected to verify non-existence of the
// next-closer name before promoting it to Result.
func detectWildcard(z *dnssec.Zone, qname string, qtype uint16) *WildcardInfo {
	sigs := z.FindRRSIGs(qname, qtype, "")
	if len(sigs) == 0 {
		return nil
	}
	qLabels := dnssec.LabelCount(qname)
	for _, sig := range sigs {
		if int(sig.Labels) >= qLabels {
			continue
		}
		closest := dnssec.LastNLabels(qname, int(sig.Labels))
		nextCloser := dnssec.LastNLabels(qname, int(sig.Labels)+1)
		return &WildcardInfo{
			Source:          "*." + closest,
			ClosestEncloser: closest,
			NextCloser:      nextCloser,
		}
	}
	return nil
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
//   - An NSEC whose range covers nextCloser.
//   - An NSEC3 whose range covers H(nextCloser).
//
// Returns (true, reason) on success, (false, "") otherwise.
func (v *Verifier) proveQnameNonExistence(z *dnssec.Zone, zoneName, nextCloser string) (bool, string) {
	// NSEC first.
	for _, c := range nsecHandlers(z, nextCloser) {
		if c.nsec.CoversName(c.owner, nextCloser) && verifiesIn(z, zoneName, c.owner, types.TypeNSEC) {
			return true, fmt.Sprintf("NSEC at %s covers next-closer %s", c.owner, nextCloser)
		}
	}
	// NSEC3.
	if found, owner := v.findCoveringNSEC3(z, zoneName, nsec3Handlers(z), nextCloser); found {
		return true, fmt.Sprintf("NSEC3 at %s covers hash of next-closer %s", owner, nextCloser)
	}
	return false, ""
}
