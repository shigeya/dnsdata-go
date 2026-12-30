package dnssec

import (
	"errors"
	"slices"
	"sync"
)

// SigStatus classifies the outcome of checking one RRSIG
// ([Zone.CheckRRSIG]). Its String form is the stable, kebab-case name
// used in JSON by the verifier package.
type SigStatus uint8

const (
	// SigInvalid: the signature does not verify over the rrset under
	// any accepted key, or the key or signature is malformed, or the
	// covered rrset is absent. It is the zero value, so a status that was
	// never set does not read as a verified signature (UF-060).
	SigInvalid SigStatus = iota
	// SigExpired: the zone's clock is after the RRSIG's expiration.
	SigExpired
	// SigNotYetValid: the zone's clock is before the RRSIG's inception.
	SigNotYetValid
	// SigUnsupportedAlgorithm: the signing key uses an algorithm this
	// package does not implement ([ErrUnsupportedAlgorithm]).
	SigUnsupportedAlgorithm
	// SigNoMatchingKey: no DNSKEY at the signer name has the RRSIG's
	// key tag and algorithm, or none of those is a zone key (the Zone
	// Key flag set, protocol 3, not revoked), or none is accepted in the
	// requested [KeyVerifyMode] (e.g. in KeyModeKSK, a key that is
	// neither trusted nor matched by a parent DS).
	SigNoMatchingKey
	// SigVerified: the signature verified (in the requested key mode).
	SigVerified
)

var sigStatusNames = [...]string{
	SigVerified:             "verified",
	SigExpired:              "expired",
	SigNotYetValid:          "not-yet-valid",
	SigUnsupportedAlgorithm: "unsupported-algorithm",
	SigNoMatchingKey:        "no-matching-key",
	SigInvalid:              "invalid",
}

// String returns "verified", "expired", "not-yet-valid",
// "unsupported-algorithm", "no-matching-key" or "invalid".
func (s SigStatus) String() string {
	if int(s) < len(sigStatusNames) {
		return sigStatusNames[s]
	}
	return "invalid"
}

// SigResult is the outcome of checking one RRSIG of an rrset
// ([Zone.CheckRRSet]). Err is non-nil when the check could not be
// carried out (the same errors [Zone.VerifyRRSIG] returns).
type SigResult struct {
	RRSig  *RRSig
	Status SigStatus
	Err    error
}

// CheckRRSIG checks one RRSIG against the rrset it covers, like
// [Zone.VerifyRRSIG], and reports why it failed. VerifyRRSIG returns
// (status == SigVerified, err) for the same arguments.
//
// The checks run in this order, the first failing one deciding the
// status: validity window (only with a clock, [Zone.SetClock]); signer
// containment ([SigInvalid] when the owner name the RRSIG rebuilds is
// not at or below its signer, see [signerContains]); key lookup by
// signer, key tag and algorithm ([Zone.FindDNSKeys]), without the keys
// that are not zone keys (RFC 4035 §5.3.1: the Zone Key flag set, and
// protocol 3) or are revoked (RFC 5011 §2.1: the REVOKE flag); key mode, which keeps the candidate keys that mode accepts
// ([SigNoMatchingKey] when none is left); signature. The signature is always checked, in every
// mode, and verifies when it verifies under any one of the remaining
// keys; otherwise the status and error are those of the first key.
func (z *Zone) CheckRRSIG(name string, typeCovered uint16, rrsig *RRSig, mode KeyVerifyMode) (SigStatus, error) {
	return z.checkRRSIG(name, rrsig, mode, func() *canonicalRRSet { return z.canonicalRRSet(name, typeCovered) })
}

// checkRRSIG is [Zone.CheckRRSIG] over the RRset at name that covered
// returns, which is called only when there is a key to check it with.
func (z *Zone) checkRRSIG(name string, rrsig *RRSig, mode KeyVerifyMode, covered func() *canonicalRRSet) (SigStatus, error) {
	if s := z.validityStatus(rrsig); s != SigVerified {
		return s, nil
	}
	if !signerContains(name, rrsig) {
		return SigInvalid, nil
	}
	keys, err := z.keysForMode(z.findSigningKeys(rrsig), mode)
	if len(keys) == 0 {
		return SigNoMatchingKey, err
	}
	digestTarget, err := covered().digestTarget(rrsig)
	if err != nil {
		return SigInvalid, err
	}
	if digestTarget == nil {
		return SigInvalid, nil
	}
	return verifyWithAny(keys, z.verified.verifyWith(digestTarget, rrsig.Signature))
}

// findSigningKeys returns the DNSKEYs rrsig names (signer, key tag and
// algorithm, [Zone.FindDNSKeys]) that may verify an RRSIG.
func (z *Zone) findSigningKeys(rrsig *RRSig) []*DNSKey {
	keys := z.FindDNSKeys(rrsig.Signer, rrsig.KeyTag, rrsig.Algorithm)
	return slices.DeleteFunc(keys, func(k *DNSKey) bool { return !k.signsZoneData() })
}

// CheckRRSet checks every RRSIG over (name, typeCovered), optionally
// filtered by signer, and returns one result per RRSIG in zone order.
// Unlike [Zone.VerifyRRSet] it does not stop at the first signature
// that verifies. [RRSetVerified] folds the results into VerifyRRSet's
// answer.
func (z *Zone) CheckRRSet(name string, typeCovered uint16, mode KeyVerifyMode, signer string) []SigResult {
	sigs := z.FindRRSIGs(name, typeCovered, signer)
	out := make([]SigResult, 0, len(sigs))
	covered := sync.OnceValue(func() *canonicalRRSet { return z.canonicalRRSet(name, typeCovered) })
	for _, sig := range sigs {
		s, err := z.checkRRSIG(name, sig, mode, covered)
		out = append(out, SigResult{RRSig: sig, Status: s, Err: err})
	}
	return out
}

// RRSetVerified applies RFC 4035 §5.3.3 "any-valid" semantics to
// results: (true, nil) when one signature verified, otherwise false
// with the first error met (nil when none). This is what
// [Zone.VerifyRRSet] returns for the same rrset.
func RRSetVerified(results []SigResult) (bool, error) {
	var firstErr error
	for _, r := range results {
		if r.Status == SigVerified {
			return true, nil
		}
		if firstErr == nil {
			firstErr = r.Err
		}
	}
	return false, firstErr
}

// validityStatus places the zone's clock against rrsig's window (both
// ends inclusive). SigVerified means inside, or no clock set.
func (z *Zone) validityStatus(rrsig *RRSig) SigStatus {
	if z.now == nil {
		return SigVerified
	}
	t := z.now().Unix()
	switch {
	case t < 0 || serialSub(t, rrsig.Inception) < 0:
		return SigNotYetValid
	case serialSub(rrsig.Expire, t) < 0:
		return SigExpired
	}
	return SigVerified
}

// serialSub returns a - b, two times in seconds, in the serial number
// arithmetic of RFC 1982, in which the 32-bit times of an RRSIG are compared
// (RFC 4034 §3.1.5): b is before the times up to 2^31 - 1 seconds after it,
// also where the 32 bits start again at 0, in 2106 (UF-070). Of two times
// 2^31 seconds apart, which have no order, a counts as the one before.
func serialSub(a, b int64) int32 { return int32(uint32(a) - uint32(b)) }

// signerContains reports whether rrsig may authenticate the RRset at
// name, judged from the names alone: name is at or below the Signer's
// Name (RFC 4035 §5.3.1), the Labels field is at most name's label count
// (§5.3.1), and the owner rebuilt from it (§5.3.2) is a strict subdomain
// of the signer, or equal to both the signer and name
// (draft-zhang-dnssec-wildcard-validation-03 §4.1). With name at or
// below the signer, that last condition is Labels >= the signer's label
// count, or, for a signer whose left-most label is an asterisk, name
// equal to the signer with Labels one less (that draft's Appendix B).
//
// It does not decide that the signer is the zone authoritative for name;
// the caller's choice of keys does.
func signerContains(name string, rrsig *RRSig) bool {
	owner, signer := canonLabels(name), canonLabels(rrsig.Signer)
	n, m, l := len(owner), len(signer), int(rrsig.Labels)
	if l > n || m > n || !slices.Equal(owner[n-m:], signer) {
		return false
	}
	if l >= m {
		return true
	}
	return n == m && l == m-1 && signer[0] == "*"
}

// keysForMode keeps the candidate keys (all with the RRSIG's signer,
// key tag and algorithm) that mode accepts as signers, with the first
// error met while deciding. No key's SEP flag is consulted.
//
//   - KeyModeNone: every key.
//   - KeyModeKSK: the authenticated KSKs ([Zone.AddTrustedKey], or a
//     DS match in the parent).
//   - KeyModeZSK: every key, when the DNSKEY rrset at the signer (which
//     holds them all) verifies in KeyModeKSK; otherwise none.
//   - KeyModeCSK: as KeyModeZSK, or else the authenticated KSKs.
//   - any other value: none.
func (z *Zone) keysForMode(keys []*DNSKey, mode KeyVerifyMode) ([]*DNSKey, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	switch mode {
	case KeyModeNone:
		return keys, nil
	case KeyModeKSK:
		return z.filterKeys(keys, z.verifyKSK)
	case KeyModeZSK:
		if ok, err := z.verifyZSK(keys[0]); !ok {
			return nil, err
		}
		return keys, nil
	case KeyModeCSK:
		ok, zskErr := z.verifyZSK(keys[0])
		if ok {
			return keys, nil
		}
		ksks, err := z.filterKeys(keys, z.verifyKSK)
		return ksks, errors.Join(zskErr, err)
	}
	return nil, nil
}

// filterKeys keeps the keys accept reports true for, with the first
// error accept returned.
func (z *Zone) filterKeys(keys []*DNSKey, accept func(*DNSKey) (bool, error)) ([]*DNSKey, error) {
	var out []*DNSKey
	var firstErr error
	for _, k := range keys {
		ok, err := accept(k)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if ok {
			out = append(out, k)
		}
	}
	return out, firstErr
}

// verifyWithAny checks a signature under each key in turn with verify:
// SigVerified as soon as one verifies, otherwise the status and error
// of the first key.
func verifyWithAny(keys []*DNSKey, verify func(*DNSKey) (bool, error)) (SigStatus, error) {
	status := SigInvalid // not the zero value, which is SigVerified
	var firstErr error
	for i, k := range keys {
		ok, err := verify(k)
		if ok && err == nil {
			return SigVerified, nil
		}
		if i == 0 {
			status, firstErr = verifyStatus(ok, err), err
		}
	}
	return status, firstErr
}

// verifyStatus maps [DNSKey.Verify]'s result to a status.
func verifyStatus(ok bool, err error) SigStatus {
	switch {
	case errors.Is(err, ErrUnsupportedAlgorithm):
		return SigUnsupportedAlgorithm
	case err != nil || !ok:
		return SigInvalid
	}
	return SigVerified
}
