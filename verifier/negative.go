package verifier

import (
	"fmt"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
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
// name ([verifiesIn]).
func (v *Verifier) proveNoDS(parent *dnssec.Zone, parentName, childName string) (code, reason string) {
	if proven, why := v.proveNoDSWithNSEC(parent, parentName, childName); proven {
		return CodeNoDS, why
	}
	if code, why := v.proveNoDSWithNSEC3(parent, parentName, childName); code != "" {
		return code, why
	}
	return "", "no NSEC/NSEC3 records prove no-DS for " + childName
}

// verifiesIn reports whether the (owner, rrtype) RRset of z, the zone
// named zoneName, verifies under an RRSIG whose signer is zoneName
// (RFC 4035 §5.3.1); a check that cannot be carried out counts as not
// verified.
func verifiesIn(z *dnssec.Zone, zoneName, owner string, rrtype uint16) bool {
	ok, err := z.VerifyRRSet(owner, rrtype, dnssec.KeyModeNone, zoneName)
	return err == nil && ok
}

// proveNoDSWithNSEC searches parent for a single NSEC RR whose owner
// matches childName AND whose bitmap has the no-DS shape (NS without
// DS or SOA). That NSEC must verify against the parent's keys.
func (v *Verifier) proveNoDSWithNSEC(parent *dnssec.Zone, parentName, childName string) (bool, string) {
	candidates := nsecHandlers(parent, childName)
	for _, c := range candidates {
		if !c.nsec.MatchesName(c.owner, childName) {
			continue
		}
		if !c.nsec.ProvesNoDS() || !verifiesIn(parent, parentName, c.owner, types.TypeNSEC) {
			continue
		}
		return true, fmt.Sprintf("NSEC at %s asserts NS without DS", c.owner)
	}
	return false, ""
}

// proveNoDSWithNSEC3 searches parent for either:
//
//   - A matching NSEC3 whose owner-hash equals H(childName) and whose
//     bitmap has the no-DS shape; or
//   - A covering NSEC3 whose range covers H(childName) AND has the
//     opt-out flag set (RFC 5155 §6).
//
// The first NSEC3PARAM in parent supplies the hash parameters. If no
// NSEC3PARAM is present, every NSEC3 in parent is tried with its own
// (algorithm, iterations, salt).
//
// The code is [CodeNoDS] for a matching denial and [CodeOptOut] for an
// Opt-Out span, empty when neither is proven.
func (v *Verifier) proveNoDSWithNSEC3(parent *dnssec.Zone, parentName, childName string) (code, reason string) {
	candidates := nsec3Handlers(parent)
	if len(candidates) == 0 {
		return "", ""
	}

	// Matching denial: owner-hash == hash(childName).
	for _, c := range candidates {
		target, err := dnssec.ComputeNSEC3Hash(childName, c.h.HashAlgorithm, c.h.Iterations, c.h.Salt)
		if err != nil {
			continue
		}
		if !bytesEqual(target, c.ownerHash) {
			continue
		}
		if !c.h.ProvesNoDS() || !verifiesIn(parent, parentName, c.owner, types.TypeNSEC3) {
			continue
		}
		return CodeNoDS, fmt.Sprintf("NSEC3 at %s (matching hash) asserts NS without DS", c.owner)
	}

	// Covering denial with opt-out.
	for _, c := range candidates {
		if !c.h.HasOptOut() {
			continue
		}
		target, err := dnssec.ComputeNSEC3Hash(childName, c.h.HashAlgorithm, c.h.Iterations, c.h.Salt)
		if err != nil {
			continue
		}
		if !c.h.CoversHash(c.ownerHash, target) || !verifiesIn(parent, parentName, c.owner, types.TypeNSEC3) {
			continue
		}
		return CodeOptOut, fmt.Sprintf("NSEC3 at %s opt-out covers hash of %s", c.owner, childName)
	}
	return "", ""
}

// nsecCandidate pairs an NSEC handler with its owner name so the
// caller does not have to re-derive Label() from the record list.
type nsecCandidate struct {
	owner string
	nsec  *dnssec.NSEC
}

// nsecHandlers returns every NSEC RR in z. ownerName candidate is
// included so canonical comparison stays a string operation.
func nsecHandlers(z *dnssec.Zone, _ string) []nsecCandidate {
	var out []nsecCandidate
	for _, rr := range z.AllRecords() {
		if rr.Type != types.TypeNSEC {
			continue
		}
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

// nsec3Handlers walks z and returns every NSEC3 record with its
// decoded owner-hash. Records whose owner cannot be base32hex-decoded
// are silently skipped (they cannot participate in proofs anyway).
func nsec3Handlers(z *dnssec.Zone) []nsec3Candidate {
	var out []nsec3Candidate
	for _, rr := range z.AllRecords() {
		if rr.Type != types.TypeNSEC3 {
			continue
		}
		h, ok := z.Handler(rr).(*dnssec.NSEC3)
		if !ok {
			continue
		}
		ownerHash, err := dnssec.OwnerHashFromName(rr.Label)
		if err != nil {
			continue
		}
		out = append(out, nsec3Candidate{owner: rr.Label, ownerHash: ownerHash, h: h})
	}
	return out
}

// bytesEqual is a small helper kept local to avoid pulling bytes.Equal
// into a file that otherwise does not import bytes.
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
