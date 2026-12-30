package verifier

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/internal/dnsname"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/wire"
	"github.com/shigeya/dnsdata-go/zone"
)

// MaxAliasHops caps the number of CNAME / DNAME redirects a single
// Validate call is willing to follow. RFC 1035 leaves the limit to
// implementations; popular validators settle near 8–16. We use 10 and
// also detect repeated qnames (a tighter loop indicator).
const MaxAliasHops = 10

// Validate walks the DNSSEC chain of trust from the root zone down to
// (qname, qtype), classifies the outcome, and returns the evidence
// gathered along the way.
//
// CNAME and DNAME redirections are chased transparently up to
// [MaxAliasHops] steps. Each hop is recorded in [Result.Aliases] and
// the final Verdict is the worst-of across all hops: any Insecure
// hop yields Insecure, any Bogus hop yields Bogus, and so on. Loops
// (a qname repeating in the chain) are reported as Bogus.
//
// See DESIGN.md §3 for the contract. Errors returned from Validate
// represent failures that prevented the verifier from forming any
// opinion (typically wrapping [ErrResolver], [ErrChainTimeout], or
// [ErrInvalidQName]); a returned Result is non-nil whenever the
// classification itself ran to completion, even when the verdict is
// Bogus or Insecure. A failing verdict carries a machine-readable
// [Result.ReasonCode]; [Result.Err] turns it into an error that wraps
// the matching sentinel ([ErrSigExpired], [ErrNoDS], …).
func (v *Verifier) Validate(ctx context.Context, qname string, qtype uint16) (*Result, error) {
	if qname == "" {
		return nil, fmt.Errorf("%w: qname is empty", ErrInvalidQName)
	}
	if _, err := wire.DomainNameToWire(strings.TrimSpace(qname)); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidQName, err)
	}
	result := &Result{
		Verdict:  VerdictIndeterminate,
		Evidence: Evidence{DNSKEYs: map[string][]string{}, DSes: map[string][]string{}, RRSIGs: map[string][]string{}},
	}
	result.work = newWork(v.newZone)
	defer func() { result.work = nil }()
	if v.cutDiscovery == CutBySigner {
		result.memo = lookupMemo{}
		defer func() { result.memo = nil }()
	}

	currentQname := normalizeQName(qname)
	seen := map[string]bool{}
	combined := VerdictIndeterminate
	var combinedSet bool

	for hop := 0; hop <= MaxAliasHops; hop++ {
		if err := ctx.Err(); err != nil {
			return result, joinChainErr(err)
		}
		if seen[currentQname] {
			setBogus(result, currentQname, "alias loop detected", CodeAliasLoop)
			v.emitVerdict(result, currentQname)
			return result, nil
		}
		seen[currentQname] = true

		outcome, err := v.validateOneHop(ctx, currentQname, qtype, result)
		if err != nil {
			return result, err
		}
		if beyond := result.work.sigs.outcome(currentQname); beyond != nil {
			outcome, result.InsecureReason = beyond, ""
		}

		if !combinedSet {
			combined = outcome.Verdict
			combinedSet = true
		} else {
			combined = combineVerdicts(combined, outcome.Verdict)
		}

		if outcome.Alias != nil {
			outcome.Alias.Verdict = outcome.Verdict
			result.Aliases = append(result.Aliases, *outcome.Alias)
			v.emitAlias(outcome.Alias)
			currentQname = outcome.Alias.Target
			continue
		}

		applyOutcome(result, outcome, combined)
		v.emitVerdict(result, currentQname)
		return result, nil
	}

	// Alias chain longer than MaxAliasHops without resolving.
	setBogus(result, currentQname, fmt.Sprintf("alias chain exceeded %d hops", MaxAliasHops), CodeAliasLimit)
	v.emitVerdict(result, currentQname)
	return result, nil
}

// applyOutcome sets the combined verdict on result and carries forward
// the terminal hop's diagnostic strings, so the caller learns *why* the
// worst hop failed (if any) or which negative proof produced a
// Secure-negative verdict. The terminal hop's values overwrite anything
// set earlier so the reported location matches the verdict.
func applyOutcome(result *Result, outcome *hopOutcome, combined Verdict) {
	result.Verdict = combined
	if outcome.BogusAt != "" {
		result.BogusAt = outcome.BogusAt
	}
	if outcome.BogusReason != "" {
		result.BogusReason = outcome.BogusReason
	}
	if outcome.InsecureAt != "" {
		result.InsecureAt = outcome.InsecureAt
	}
	if outcome.InsecureReason != "" {
		result.InsecureReason = outcome.InsecureReason
	}
	if outcome.ReasonCode != "" {
		result.ReasonCode = outcome.ReasonCode
	}
	if outcome.NegativeReason != "" {
		result.NegativeReason = outcome.NegativeReason
	}
	if outcome.Wildcard != nil {
		result.Wildcard = outcome.Wildcard
	}
	if result.Verdict == VerdictSecure {
		result.Answer = outcome.Answer
	}
	if result.Verdict == VerdictSecureNoData || result.Verdict == VerdictSecureNXDomain {
		result.NegativeSOA = outcome.NegativeSOA
	}
}

// setBogus records a Bogus verdict decided outside a hop outcome.
func setBogus(result *Result, at, reason, code string) {
	result.Verdict = VerdictBogus
	result.BogusAt = at
	result.BogusReason = reason
	result.ReasonCode = code
}

// hopOutcome is the inner result of one [validateOneHop] call.
//
// Exactly one of {terminal verdict, Alias} is meaningful: when Alias
// is non-nil the caller should redirect to Alias.Target and run the
// next hop; otherwise the hop is terminal and Verdict is the answer.
type hopOutcome struct {
	Verdict        Verdict
	BogusAt        string
	BogusReason    string
	InsecureAt     string
	InsecureReason string
	NegativeReason string
	NegativeSOA    *NegativeSOA
	ReasonCode     string
	Alias          *AliasStep
	Wildcard       *WildcardInfo
	Answer         *Answer // the verified RRset of a terminal positive hop
}

// validateOneHop runs a single chain-walk + leaf-resolution against
// (qname, qtype). It mutates result.Chain / result.Evidence as it
// walks, but does NOT touch result.Verdict / result.Aliases — those
// are the caller's responsibility.
func (v *Verifier) validateOneHop(ctx context.Context, qname string, qtype uint16, result *Result) (*hopOutcome, error) {
	// Step 1: load and validate the root zone.
	rootZone, err := v.validateRoot(ctx, result)
	if err != nil {
		return nil, err
	}
	if rootZone == nil {
		// validateRoot set result.Verdict / Bogus*; mirror into the
		// outcome so the outer loop can combine verdicts.
		return bogusOutcome(result.BogusAt, result.BogusReason, result.ReasonCode), nil
	}

	// Step 2: descend through each label boundary that's actually a
	// zone cut (with CutBySigner, through the cuts found from the
	// signers; see zoneNames).
	names, bySigner, err := v.zoneNames(ctx, qname, qtype, result)
	if err != nil {
		return nil, err
	}
	currentZone := rootZone
	currentName := "."
	for _, childName := range names {
		if err := ctx.Err(); err != nil {
			return nil, joinChainErr(err)
		}
		// The DS at a zone cut is data of the parent zone, whose keys sign
		// it (RFC 4035 §2.4): a query for it ends there.
		wantsDS := qtype == types.TypeDS && childName == qname
		d, err := v.descendInto(ctx, currentZone, currentName, childName, wantsDS, result)
		if err != nil {
			return nil, err
		}
		if beyond := result.work.sigs.outcome(qname); beyond != nil {
			return beyond, nil
		}
		if d.status == descendDescended || d.status == descendBogus {
			v.addStep(result, summarizeZone(childName, d.zone, d.answer, d.ksk, d.sigs))
		}
		switch d.status {
		case descendDescended:
			currentZone = d.zone
			currentName = childName
		case descendInsecure:
			return &hopOutcome{
				Verdict:        VerdictInsecure,
				InsecureAt:     childName,
				InsecureReason: result.InsecureReason,
				ReasonCode:     d.code,
			}, nil
		case descendBogus:
			reason := result.BogusReason
			if reason == "" {
				reason = "DS or DNSKEY verification failed"
			}
			return bogusOutcome(childName, reason, result.ReasonCode), nil
		case descendNoCut:
			// childName is not a zone cut under currentZone — most
			// often this is qname itself (handled by falling through
			// to leaf resolution after the loop), but it can also be
			// an empty non-terminal between two real cuts (e.g.
			// "ad.jp." between "jp." and "wide.ad.jp."). Continue so
			// the loop tries deeper descendants against the same
			// currentZone; descent only finalises when descendantZones
			// is exhausted, or a real cut is found and verified.
			continue
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, joinChainErr(err)
	}
	return v.resolveLeaf(ctx, currentZone, currentName, qname, qtype, bySigner, result)
}

// resolveLeaf handles the final step of a hop: load the answer to
// qname/qtype, one of the zone apex of name currentName, and either return
// a terminal verdict or surface an alias hop. CNAME at qname and DNAME at
// any ancestor of qname are followed; missing rrsets fall through to NSEC /
// NSEC3 negative proofs. The verdict comes from this answer alone.
// bySigner (cuts found with CutBySigner) first runs the no-DS test the
// label walk would have made below currentName ([Verifier.insecureBelow]).
func (v *Verifier) resolveLeaf(ctx context.Context, apex *dnssec.Zone, currentName, qname string, qtype uint16, bySigner bool, result *Result) (*hopOutcome, error) {
	currentZone, added, err := v.loadAnswer(ctx, apex, currentName, qname, qtype, result)
	if err != nil {
		return nil, err
	}
	if bySigner {
		if hop := v.insecureBelow(currentZone, currentName, qname, result); hop != nil {
			return hop, nil
		}
	}
	if added > 0 {
		// An RRSIG is not signed itself (RFC 4035 §2.2), so an answer of
		// RRSIGs is neither Secure nor Bogus.
		if qtype == types.TypeRRSIG || (qtype == types.TypeNSEC && holdsParentNSEC(currentZone, qname)) {
			return &hopOutcome{Verdict: VerdictIndeterminate}, nil
		}
		check, err := v.checkRRSet(currentZone, currentName, qname, qtype, dnssec.KeyModeNone, result)
		if err != nil {
			return nil, err
		}
		if !check.ok {
			if qtype == types.TypeCNAME {
				// The CNAME synthesised from a DNAME has no RRSIG.
				if hop, err := v.throughDNAME(currentZone, currentName, qname, qtype, result); err != nil || hop != nil {
					return hop, err
				}
			}
			v.addZoneSigs(result, currentName, check.sigs)
			return bogusOutcome(currentName,
				fmt.Sprintf("RRSIG over %s/%s did not verify", qname, qtypeMnemonic(qtype)), check.code), nil
		}
		// Verified. If the covering RRSIG's Labels field indicates
		// wildcard synthesis, RFC 4035 §5.3.4 also requires a proof
		// that the next-closer name does not exist — otherwise the
		// wildcard rrset could be replayed at any non-existent name.
		wc, failed := v.provenWildcard(currentZone, currentName, qname, qtype, check.sigs, result)
		if failed != nil {
			return failed, nil
		}
		answer, err := v.buildAnswer(currentZone, currentName, qname, qtype, result.work)
		if err != nil {
			return nil, err
		}
		return &hopOutcome{Verdict: VerdictSecure, Wildcard: wc, Answer: answer}, nil
	}

	// Resolver placed records into currentZone but none matched
	// qtype. Look for an alias before declaring NODATA. DNAME goes
	// first: a DNAME answer also carries the CNAME synthesised from
	// it, and that CNAME has no RRSIG of its own (RFC 6672 §5.3.1), so
	// trying CNAME first would report the signed DNAME as Bogus. The
	// target is derived from the DNAME; the synthesised CNAME is not
	// used.
	if hop, err := v.throughDNAME(currentZone, currentName, qname, qtype, result); err != nil || hop != nil {
		return hop, err
	}
	if followsCNAME(qtype) {
		if _, hop, err := v.tryCNAME(currentZone, currentName, qname, result); err != nil {
			return nil, err
		} else if hop != nil {
			return hop, nil
		}
	}

	// No alias — fall back to negative-existence proofs. One that rests
	// on an Opt-Out span is Insecure (RFC 5155 §9.2).
	if proven, reason, span := v.proveNoData(currentZone, currentName, qname, qtype, result.work); span != nil {
		return span.outcome(), nil
	} else if proven {
		return &hopOutcome{
			Verdict:        VerdictSecureNoData,
			NegativeReason: reason,
			NegativeSOA:    v.negativeSOA(currentZone, currentName, result.work),
		}, nil
	}
	if proven, reason, span := v.proveNXDomain(currentZone, currentName, qname, result.work); span != nil {
		return span.outcome(), nil
	} else if proven {
		return &hopOutcome{
			Verdict:        VerdictSecureNXDomain,
			NegativeReason: reason,
			NegativeSOA:    v.negativeSOA(currentZone, currentName, result.work),
		}, nil
	}
	return &hopOutcome{Verdict: VerdictIndeterminate}, nil
}

// followsCNAME reports whether a query for qtype goes on at the target of
// a CNAME (RFC 1034 §3.6.2): not one for the CNAME or for *, which the
// CNAME matches, nor for the types that are at the same name as it
// (RFC 4035 §2.5).
func followsCNAME(qtype uint16) bool {
	switch qtype {
	case types.TypeCNAME, types.TypeNSEC, types.TypeRRSIG:
		return false
	}
	return !isQTypeOrMeta(qtype)
}

// throughDNAME returns the hop of a DNAME above qname, or nil when there is
// none. A query for the CNAME does not go on at the DNAME's target: qname
// has a CNAME, the one synthesised from the DNAME (RFC 6672 §3.1). It has
// no RRSIG to make it a Secure answer, so the hop is Indeterminate once the
// DNAME has verified.
func (v *Verifier) throughDNAME(currentZone *dnssec.Zone, currentName, qname string, qtype uint16, result *Result) (*hopOutcome, error) {
	_, hop, err := v.tryDNAME(currentZone, currentName, qname, result)
	if err != nil || hop == nil {
		return nil, err
	}
	if qtype == types.TypeCNAME && hop.Alias != nil {
		return &hopOutcome{Verdict: VerdictIndeterminate}, nil
	}
	return hop, nil
}

// holdsParentNSEC reports whether z holds, at name, the NSEC of the parent
// side of a zone cut: NS without SOA (RFC 4035 §5.2). A server of both
// zones may answer a query for the NSEC with it, alone or next to the
// child's (RFC 4035 §3), but it does not list the types at name, so such an
// answer is neither Secure nor Bogus. Its signature is not looked at: the
// verdict, Indeterminate, is that of an answer without the record.
func holdsParentNSEC(z *dnssec.Zone, name string) bool {
	return slices.ContainsFunc(z.FindRRSet(name, types.TypeNSEC), func(rr *zone.ResourceRecord) bool {
		n, ok := z.Handler(rr).(*dnssec.NSEC)
		return ok && n.CoversType(types.TypeNS) && !n.CoversType(types.TypeSOA)
	})
}

// combineVerdicts merges a per-hop verdict into the running total
// using a worst-of policy. The ordering, from "best" to "worst", is:
//
//	Secure < SecureNoData ~ SecureNXDomain < Indeterminate < Insecure < Bogus
//
// Secure-negative variants are treated as equivalent to Secure for
// the purposes of merging because both indicate "the chain reached
// a signed conclusion"; the kind of secure result the chain produced
// is preserved only when nothing worse follows.
func combineVerdicts(a, b Verdict) Verdict {
	if a == VerdictBogus || b == VerdictBogus {
		return VerdictBogus
	}
	if a == VerdictInsecure || b == VerdictInsecure {
		return VerdictInsecure
	}
	if a == VerdictIndeterminate || b == VerdictIndeterminate {
		return VerdictIndeterminate
	}
	// Both are some flavour of Secure. Prefer the most specific —
	// if either side is a secure-negative, surface that (callers
	// generally want to know "the redirect terminated at a NODATA").
	if b == VerdictSecure {
		return a
	}
	return b
}

// descendStatus is the four-way outcome of a single descent step.
type descendStatus uint8

const (
	descendBogus    descendStatus = iota // DS or DNSKEY verification failed
	descendInsecure                      // parent provided NSEC proof of no-DS
	descendNoCut                         // parent returned no DS records (child is not a zone)
	descendDescended
)

// descent is the outcome of one [Verifier.descendInto] step.
type descent struct {
	status descendStatus
	answer *dnssec.Zone   // the answer to the DS query
	zone   *dnssec.Zone   // the child zone, once its DNSKEYs are loaded
	ksk    *dnssec.DNSKey // the child KSK, when descended
	sigs   []SigCheck     // the DS, then DNSKEY, RRSIG checks made
	code   string         // why the delegation is insecure, for descendInsecure
}

// descendInto attempts to walk one level of the chain: load and
// verify the DS rrset for childName at parentZone, then load and
// verify the DNSKEY rrset for childName, returning the new child
// dnssec.Zone if successful.
//
// When the parent returns no DS records, descendInto inspects the
// same response for an NSEC / NSEC3 proof of no-DS. A valid proof
// classifies childName as an Insecure delegation; absence of proof
// keeps the previous "treat as NoCut" behaviour so existing callers
// that ask for DS at a non-zone-cut name (e.g. qname itself) still
// proceed to leaf resolution. With wantsDS the DS itself is what the query
// is for, and childName is a NoCut when it has one.
//
// parent holds the DNSKEYs of the zone parentName; the DS or the proof comes
// from the answer to the DS query alone.
func (v *Verifier) descendInto(ctx context.Context, parent *dnssec.Zone, parentName, childName string, wantsDS bool, result *Result) (descent, error) {
	answer, dsCount, err := v.loadAnswer(ctx, parent, parentName, childName, types.TypeDS, result)
	if err != nil {
		return descent{status: descendBogus}, err
	}
	if dsCount == 0 {
		return v.noDSDescent(answer, parentName, childName, result), nil
	}
	if wantsDS {
		return descent{status: descendNoCut}, nil
	}

	// DS rrset must be signed by parent zone's keys.
	dsCheck, err := v.checkRRSet(answer, parentName, childName, types.TypeDS, dnssec.KeyModeNone, result)
	if err != nil {
		return descent{status: descendBogus}, err
	}
	d := descent{status: descendBogus, answer: answer, sigs: dsCheck.sigs}
	if !dsCheck.ok {
		result.BogusReason = fmt.Sprintf("DS rrset for %s did not verify under %s", childName, parentName)
		result.ReasonCode = dsCheck.code
		return d, nil
	}
	if _, failed := v.checkWildcard(answer, parentName, childName, types.TypeDS, result.work); failed != nil {
		if failed.Verdict == VerdictInsecure {
			result.InsecureReason = failed.InsecureReason
			return descent{status: descendInsecure, code: failed.ReasonCode}, nil
		}
		result.BogusReason, result.ReasonCode = failed.BogusReason, failed.ReasonCode
		return d, nil
	}
	if dsSetUnusable(answer, childName) {
		result.InsecureReason = fmt.Sprintf(
			"no DS for %s at %s has a supported algorithm and digest type", childName, parentName)
		return descent{status: descendInsecure, code: CodeDSUnsupported, sigs: dsCheck.sigs}, nil
	}

	// The child zone gets no parent pointer: the keys that may sign its
	// DNSKEY rrset are exactly those matched below, against the DS rrset
	// that has just verified, and no other DS in the answer counts.
	d.zone = v.newZone()
	if _, err := v.loadRecords(ctx, d.zone, childName, types.TypeDNSKEY, result); err != nil {
		return d, err
	}

	// Match the child's keys against the parent's (validated) DS
	// records, and trust exactly those keys as KSKs: the DNSKEY rrset
	// must verify under one of them.
	ksks, err := matchKSKWithDS(d.zone, answer, childName, result.work.sigs)
	if err != nil {
		result.BogusReason = err.Error()
		result.ReasonCode = keyMatchCode(err)
		return d, nil
	}
	result.work.sigs.trust(childName, ksks)

	dnskeyCheck, err := v.checkRRSet(d.zone, childName, childName, types.TypeDNSKEY, dnssec.KeyModeKSK, result)
	if err != nil {
		return d, err
	}
	d.sigs = append(d.sigs, dnskeyCheck.sigs...)
	if !dnskeyCheck.ok {
		result.BogusReason = fmt.Sprintf("DNSKEY rrset for %s did not verify under its own KSK", childName)
		result.ReasonCode = dnskeyCheck.code
		return d, nil
	}
	d.status, d.ksk = descendDescended, signingKSK(ksks, dnskeyCheck.sigs)
	d.zone = v.withVerifiedKeys(d.zone, childName, result.work)
	return d, nil
}

// withVerifiedKeys returns a zone holding, of the records of z, the answer
// to the DNSKEY query for the zone named name, the DNSKEY rrset at name,
// which has just verified, with its RRSIGs. Signatures over the zone's data
// are checked with these keys from now on ([sigChecker.setKeys]).
func (v *Verifier) withVerifiedKeys(z *dnssec.Zone, name string, w *work) *dnssec.Zone {
	out := v.newZone()
	for _, rr := range z.FindRRSet(name, types.TypeDNSKEY) {
		out.AddRR(rr)
	}
	for _, sig := range rrsigsOver(z, name, types.TypeDNSKEY, name) {
		out.AddRR(sig.rr)
	}
	w.sigs.setKeys(out, name)
	return out
}

// signingKSK returns the authenticated KSK that signed a zone's DNSKEY
// rrset: the first of ksks named by a verified RRSIG in sigs (the
// DNSKEY rrset's checks), or the first of ksks when none is (which a
// verified rrset rules out).
func signingKSK(ksks []*dnssec.DNSKey, sigs []SigCheck) *dnssec.DNSKey {
	for _, s := range sigs {
		if s.Result != SigVerified {
			continue
		}
		for _, k := range ksks {
			if k.KeyTag == s.KeyTag && k.Algorithm == s.Algorithm {
				return k
			}
		}
	}
	return ksks[0]
}

// noDSDescent classifies a childName for which parentZone, the zone
// named parentName, returned no DS: an Insecure delegation when a no-DS
// proof verifies, otherwise not a zone cut.
func (v *Verifier) noDSDescent(parentZone *dnssec.Zone, parentName, childName string, result *Result) descent {
	if belowDNAME(parentZone, childName) {
		// A name below a DNAME is never a zone cut (RFC 6672 §2.4),
		// and denial records for the DNAME owner say nothing about
		// it (RFC 6840 §4.1). Leaf resolution follows the DNAME.
		return descent{status: descendNoCut}
	}
	if code, reason := v.proveNoDS(parentZone, parentName, childName, result.work); code != "" {
		result.InsecureReason = reason
		return descent{status: descendInsecure, code: code}
	}
	return descent{status: descendNoCut}
}

// dsSetUnusable reports whether every DS for childName in parentZone
// parses and none has both an algorithm and a digest type this library
// implements. Such a delegation has no supported authentication path
// and is treated as if no DS existed: Insecure (RFC 4035 §5.2,
// RFC 6840 §5.2; UF-017). A DS whose algorithm is implemented keeps the
// usual DS / DNSKEY checks, so a key it matches whose signature does not
// verify is still Bogus.
func dsSetUnusable(parentZone *dnssec.Zone, childName string) bool {
	for _, rr := range parentZone.FindRRSet(childName, types.TypeDS) {
		ds, ok := parentZone.Handler(rr).(*dnssec.DS)
		if !ok {
			return false
		}
		if dnssec.SupportsAlgorithm(ds.Algorithm) && dnssec.SupportsDigestType(ds.DigestType) {
			return false
		}
	}
	return true
}

// keyMatchCode names why [matchKSKWithDS] found no key.
func keyMatchCode(err error) string {
	switch {
	case errors.Is(err, ErrNoDNSKEY):
		return CodeNoDNSKEY
	case errors.Is(err, ErrNoDS):
		return CodeNoDS
	}
	return CodeDSMismatch
}

// belowDNAME reports whether z holds a DNAME at a proper ancestor of
// name. Whether it verifies is left to leaf resolution: skipping a
// no-DS proof can only make the verdict stricter.
func belowDNAME(z *dnssec.Zone, name string) bool {
	for _, anc := range ancestorsOf(name) {
		if dnssec.EqualCanonicalNames(anc, name) {
			continue
		}
		if len(z.FindRRSet(anc, types.TypeDNAME)) > 0 {
			return true
		}
	}
	return false
}

// validateRoot loads the root DNSKEY rrset, matches it against the
// configured trust anchors, and verifies the rrset signature. It adds
// the root's step to the chain, and returns nil (with the Bogus
// verdict set on result) when the root does not validate.
func (v *Verifier) validateRoot(ctx context.Context, result *Result) (*dnssec.Zone, error) {
	rootZone := v.newZone()
	if _, err := v.loadRecords(ctx, rootZone, ".", types.TypeDNSKEY, result); err != nil {
		return nil, err
	}
	rootKSKs, err := matchKSKWithAnchors(rootZone, v.anchors, result.work.sigs)
	if err != nil {
		// Bogus is a classified verdict, not a Validate error.
		v.addStep(result, summarizeZone(".", rootZone, nil, nil, nil))
		setBogus(result, ".", err.Error(), CodeTrustAnchorMismatch)
		return nil, nil
	}
	result.work.sigs.trust(".", rootKSKs)
	check, err := v.checkRRSet(rootZone, ".", ".", types.TypeDNSKEY, dnssec.KeyModeKSK, result)
	if err != nil {
		return nil, err
	}
	if !check.ok {
		v.addStep(result, summarizeZone(".", rootZone, nil, nil, check.sigs))
		setBogus(result, ".", "root DNSKEY rrset signature did not verify", check.code)
		return nil, nil
	}
	v.addStep(result, summarizeZone(".", rootZone, nil, signingKSK(rootKSKs, check.sigs), check.sigs))
	return v.withVerifiedKeys(rootZone, ".", result.work), nil
}

// loadRecords issues one resolver Query and appends every returned
// record to z. The presentation values are also captured in result.Evidence.
//
// When a [Cache] is attached (via [WithCache]) the lookup goes through
// the cache first; a hit reuses the previously fetched records and
// skips the resolver entirely. Both hits and fresh fetches feed the
// same [applyRecords] path so result.Evidence is populated identically
// in either case. Resolver errors are NEVER cached.
func (v *Verifier) loadRecords(ctx context.Context, z *dnssec.Zone, name string, qtype uint16, result *Result) (int, error) {
	records, err := v.fetchRecords(ctx, name, qtype, result)
	if err != nil {
		return 0, err
	}
	return v.applyRecords(records, z, name, qtype, result), nil
}

// loadAnswer issues one query in the zone apex of name apexName and returns
// the answer as a zone of its own, with the count of [applyRecords]. The
// answers of one zone are not joined: each carries all that its data or its
// denial takes (RFC 4035 §3.1, RFC 5155 §7.2), and a server may give the
// same RRset other data or signatures in the next. Only the DNSKEY rrset at
// the apex is the one that apex holds, which the walk has verified.
func (v *Verifier) loadAnswer(ctx context.Context, apex *dnssec.Zone, apexName, name string, qtype uint16, result *Result) (*dnssec.Zone, int, error) {
	z := v.newZone()
	if qtype == types.TypeDNSKEY && dnssec.EqualCanonicalNames(name, apexName) {
		for _, rr := range apex.AllRecords() {
			z.AddRR(rr)
		}
	}
	count, err := v.loadRecords(ctx, z, name, qtype, result)
	return z, count, err
}

// fetchRecords returns the records of one lookup without placing them in
// a zone: from the call's memo ([CutBySigner] only, no event), else the
// [Cache], else the resolver. A fetched answer goes to the cache and the
// memo.
//
// Only the records of class IN, the class asked for, are returned: an RRSIG
// is for an RRset of its own class (RFC 4035 §5.3.1), and neither a key nor
// data of another class is an answer (UF-069).
func (v *Verifier) fetchRecords(ctx context.Context, name string, qtype uint16, result *Result) ([]*zone.ResourceRecord, error) {
	records, err := v.lookup(ctx, name, qtype, result)
	if !slices.ContainsFunc(records, isOtherClass) {
		return records, err
	}
	return slices.DeleteFunc(slices.Clone(records), isOtherClass), err
}

func isOtherClass(rr *zone.ResourceRecord) bool { return rr.Class != types.ClassIN }

// lookup is fetchRecords with the records of every class.
func (v *Verifier) lookup(ctx context.Context, name string, qtype uint16, result *Result) ([]*zone.ResourceRecord, error) {
	key := lookupKey{name: normalizeQName(name), qtype: qtype}
	if records, ok := result.memo[key]; ok {
		return records, nil
	}
	if v.cache != nil {
		if cached, ok := v.cache.Get(name, qtype); ok {
			v.emitLookup(StepCacheHit, name, qtype)
			result.remember(key, cached)
			return cached, nil
		}
	}
	v.emitLookup(StepQuery, name, qtype)
	resp, err := v.resolver.Query(ctx, name, qtype)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return nil, joinChainErr(err)
		}
		return nil, errors.Join(ErrResolver, err)
	}
	// Non-zero RCODE is surfaced as data by the resolver layer but is a
	// hard error for chain validation (RFC 4035 §5): we cannot prove
	// anything from a SERVFAIL or REFUSED. NXDOMAIN (3) and NODATA
	// (records empty, RCODE 0) are handled downstream as "no records
	// present" and need their own NSEC/NSEC3 proofs.
	if resp.RCode != 0 && resp.RCode != 3 {
		return nil, errors.Join(ErrResolver, fmt.Errorf("RCODE=%d", resp.RCode))
	}
	if v.cache != nil {
		v.cache.Put(name, qtype, resp.Records)
	}
	result.remember(key, resp.Records)
	return resp.Records, nil
}

// applyRecords appends each record to z, updates result.Evidence for
// the DNSSEC-bookkeeping types, and returns the count of records of
// type qtype owned by name. Shared by the resolver-miss and cache-hit
// paths so the two produce indistinguishable bookkeeping.
//
// The owner check matters for recursive resolvers: they follow a CNAME
// or DNAME themselves and put the target's rrset (same type, different
// owner) into the same answer. Counting those would make the caller
// look for a qname rrset that is not there.
//
// A DNSKEY is taken only from the answer to the DNSKEY query for its
// own owner name, the rrset the descent authenticates. One carried in
// any other answer is dropped: once in z it would sign data checked in
// KeyModeNone without having been authenticated. For the same reason a z
// that holds that rrset already, because the walk verified it, keeps it as
// it is: a second answer to the query, which may differ from the first,
// adds no DNSKEY, and the records counted are the verified ones.
//
// An RRSIG is added once: each in z is checked.
func (v *Verifier) applyRecords(records []*zone.ResourceRecord, z *dnssec.Zone, name string, qtype uint16, result *Result) int {
	result.work.nextAnswer()
	seen := map[sigRecord]struct{}{}
	for _, rr := range z.FindRRSet(name, types.TypeRRSIG) {
		seen[sigRecordOf(rr)] = struct{}{}
	}
	count := 0
	takesKeys := qtype == types.TypeDNSKEY
	if takesKeys {
		count = len(z.FindRRSet(name, types.TypeDNSKEY))
		takesKeys = count == 0
	}
	for _, rr := range records {
		if rr.Type == types.TypeDNSKEY && (!takesKeys || !dnssec.EqualCanonicalNames(rr.Label, name)) {
			continue
		}
		if rr.Type == types.TypeRRSIG {
			if _, twice := seen[sigRecordOf(rr)]; twice {
				continue
			}
			seen[sigRecordOf(rr)] = struct{}{}
		}
		z.AddRR(rr)
		switch rr.Type {
		case types.TypeDNSKEY, types.TypeDS:
			result.work.addEvidence(&result.Evidence, rr.Type, rr.Label, rr.Value)
		case types.TypeRRSIG:
			result.work.addEvidence(&result.Evidence, rr.Type, rr.Label+"/"+v.rrsigCoveredMnemonic(rr, qtype), rr.Value)
		}
		if rr.Type == qtype && dnssec.EqualCanonicalNames(rr.Label, name) {
			count++
		}
	}
	return count
}

// sigRecord names an RRSIG record by its content: two that differ in the TTL
// are the same one (RFC 2181 §5).
type sigRecord struct {
	owner string // canonical
	class uint16
	value string
}

func sigRecordOf(rr *zone.ResourceRecord) sigRecord {
	return sigRecord{dnsname.Canonical(rr.Label), rr.Class, rr.Value}
}

// rrsigCoveredMnemonic names the type an RRSIG covers, the type part of
// its evidence key, so that the signatures of one RRset share a key
// whatever query carried them (UF-012). An RRSIG whose value does not
// parse falls back to the query type, the key used before.
func (v *Verifier) rrsigCoveredMnemonic(rr *zone.ResourceRecord, qtype uint16) string {
	if sig, ok := rr.HandlerFrom(v.registry).(*dnssec.RRSig); ok {
		return qtypeMnemonic(sig.TypeCovered)
	}
	return qtypeMnemonic(qtype)
}

// withoutSpace takes away the white space a digest may be split by.
var withoutSpace = strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "")

// matchKSKWithAnchors returns every DNSKEY in the root zone whose DS
// digest matches one of the configured trust anchors. The SEP flag is
// not consulted (RFC 4034 §2.1.1: it is a hint only). White space may
// split a digest (RFC 4034 §5.3). An anchor whose digest is empty or not
// read is left out, and named in the error when no other one matches: they
// are written by hand.
func matchKSKWithAnchors(rootZone *dnssec.Zone, anchors *dnssec.RootAnchors, sigs *sigChecker) ([]*dnssec.DNSKey, error) {
	if anchors == nil || len(anchors.DS) == 0 {
		return nil, errors.New("no trust anchors configured")
	}
	var dsSet []*dnssec.DS
	var unread strings.Builder
	for _, anchor := range anchors.DS {
		digest, err := hex.DecodeString(withoutSpace.Replace(anchor.Digest))
		switch {
		case err != nil:
			fmt.Fprintf(&unread, `; the digest of the anchor with key tag %d is not hexadecimal: "%s"`, anchor.KeyTag, anchor.Digest)
		case len(digest) == 0:
			fmt.Fprintf(&unread, "; the digest of the anchor with key tag %d is empty", anchor.KeyTag)
		default:
			dsSet = append(dsSet, dnssec.NewDS(nil, anchor.KeyTag, anchor.Algorithm, anchor.DigestType, digest))
		}
	}
	if ksks := keysMatchingDS(rootZone, ".", dsSet, sigs); len(ksks) > 0 {
		return ksks, nil
	}
	return nil, fmt.Errorf("%w%s", ErrTrustAnchorMismatch, unread.String())
}

// matchKSKWithDS returns every DNSKEY in childZone whose DS digest
// matches one of the DS records present at parentZone under childName,
// those of SHA-1 aside where one of SHA-256 is there ([withoutSHA1]).
// The SEP flag is not consulted.
func matchKSKWithDS(childZone, parentZone *dnssec.Zone, childName string, sigs *sigChecker) ([]*dnssec.DNSKey, error) {
	if len(childZone.FindRRSet(childName, types.TypeDNSKEY)) == 0 {
		return nil, fmt.Errorf("%w at %s", ErrNoDNSKEY, childName)
	}
	dsRRs := parentZone.FindRRSet(childName, types.TypeDS)
	if len(dsRRs) == 0 {
		return nil, fmt.Errorf("%w at %s", ErrNoDS, childName)
	}
	var dsSet []*dnssec.DS
	for _, rr := range dsRRs {
		if ds, ok := parentZone.Handler(rr).(*dnssec.DS); ok {
			dsSet = append(dsSet, ds)
		}
	}
	if ksks := keysMatchingDS(childZone, childName, withoutSHA1(dsSet), sigs); len(ksks) > 0 {
		return ksks, nil
	}
	return nil, fmt.Errorf("no DNSKEY at %s matched a DS in parent", childName)
}

// DS digest types (RFC 4034 §5.1.3, RFC 4509 §5).
const (
	digestSHA1   = 1
	digestSHA256 = 2
)

// withoutSHA1 returns dsSet without the DS records of digest type SHA-1 when
// it has one of SHA-256 (RFC 4509 §3), or dsSet as it is. One of an
// algorithm this library does not implement does not count: without the
// others the delegation would be Insecure.
func withoutSHA1(dsSet []*dnssec.DS) []*dnssec.DS {
	if !slices.ContainsFunc(dsSet, func(ds *dnssec.DS) bool {
		return ds.DigestType == digestSHA256 && dnssec.SupportsAlgorithm(ds.Algorithm)
	}) {
		return dsSet
	}
	return slices.DeleteFunc(slices.Clone(dsSet), func(ds *dnssec.DS) bool { return ds.DigestType == digestSHA1 })
}

// keysMatchingDS returns the DNSKEYs at name in z whose key tag,
// algorithm and digest match one of dsSet. Each digest compared counts as a
// check of sigs; past its limit no key matches.
func keysMatchingDS(z *dnssec.Zone, name string, dsSet []*dnssec.DS, sigs *sigChecker) []*dnssec.DNSKey {
	var out []*dnssec.DNSKey
	for _, rr := range z.FindRRSet(name, types.TypeDNSKEY) {
		k, ok := z.Handler(rr).(*dnssec.DNSKey)
		if !ok {
			continue
		}
		digestData, err := k.DSDigestData()
		if err != nil {
			continue
		}
		for _, ds := range dsSet {
			if ds.KeyTag != k.KeyTag || ds.Algorithm != k.Algorithm {
				continue
			}
			if !sigs.take(1) {
				return nil
			}
			if matched, err := ds.VerifyDigest(digestData); err == nil && matched {
				out = append(out, k)
				break
			}
		}
	}
	return out
}

// summarizeZone collects a [ZoneStep] for the result chain. The DNSKEYs
// are read from z (nil when the walk did not load them), the DS records
// from parent, which the descent loaded them into (nil for the root).
func summarizeZone(zoneName string, z, parent *dnssec.Zone, ksk *dnssec.DNSKey, sigs []SigCheck) ZoneStep {
	step := ZoneStep{
		Zone:       zoneName,
		DNSKEYs:    summarizeDNSKEYs(zoneName, z),
		DSDigests:  summarizeDS(zoneName, parent),
		Signatures: sigs,
	}
	if ksk != nil {
		step.SignedBy = &KeySummary{
			KeyTag:    ksk.KeyTag,
			Algorithm: ksk.Algorithm,
			SEP:       ksk.IsSecureEntryPoint(),
		}
	}
	return step
}

// summarizeDNSKEYs lists the DNSKEYs at zoneName held by z.
func summarizeDNSKEYs(zoneName string, z *dnssec.Zone) []KeySummary {
	if z == nil {
		return nil
	}
	var out []KeySummary
	for _, rr := range z.FindRRSet(zoneName, types.TypeDNSKEY) {
		k, ok := z.Handler(rr).(*dnssec.DNSKey)
		if !ok {
			continue
		}
		out = append(out, KeySummary{KeyTag: k.KeyTag, Algorithm: k.Algorithm, SEP: k.IsSecureEntryPoint()})
	}
	return out
}

// summarizeDS lists the DS records for zoneName held by parent.
func summarizeDS(zoneName string, parent *dnssec.Zone) []DSSummary {
	if parent == nil {
		return nil
	}
	var out []DSSummary
	for _, rr := range parent.FindRRSet(zoneName, types.TypeDS) {
		ds, ok := parent.Handler(rr).(*dnssec.DS)
		if !ok {
			continue
		}
		out = append(out, DSSummary{
			KeyTag:     ds.KeyTag,
			Algorithm:  ds.Algorithm,
			DigestType: ds.DigestType,
		})
	}
	return out
}

// descendantZones returns the proper-suffix zone names of qname, from
// shallowest to deepest, excluding the root and qname itself.
//
//	qname = "www.example.com." → ["com.", "example.com.", "www.example.com."]
//
// The last entry (qname) is included so the descent loop can detect a
// "no DS at qname" no-cut case and stop one level above.
func descendantZones(qname string) []string {
	qname = normalizeQName(qname)
	if qname == "." {
		return nil
	}
	labels := wire.SplitLabels(qname) // escaped dots stay in their label (UF-014)
	out := make([]string, 0, len(labels))
	for i := len(labels) - 1; i >= 0; i-- {
		out = append(out, strings.Join(labels[i:], ".")+".")
	}
	return out
}

// normalizeQName returns the canonical spelling of s, without the white
// space around it.
func normalizeQName(s string) string {
	return dnsname.Canonical(strings.TrimSpace(s))
}

// newZone returns an empty zone whose RRSIG checks use the verifier's
// clock (RFC 4035 §5.3.1: a signature outside its validity window does
// not verify) and the signatures it remembers, and whose handlers come from
// the verifier's registry.
func (v *Verifier) newZone() *dnssec.Zone {
	z := dnssec.NewZone()
	z.SetClock(v.now)
	z.SetVerifiedSignatures(v.verified)
	z.SetRegistry(v.registry)
	return z
}

// qtypeMnemonic returns the canonical type name or "TYPE<n>" for
// unknown types, matching presentation-form RR rendering.
func qtypeMnemonic(t uint16) string {
	return types.RRTypeName(t)
}

// joinChainErr wraps ctx errors as ErrChainTimeout. context.Canceled
// also routes here because, from the verifier's point of view, both
// are "the chain walk could not finish".
func joinChainErr(err error) error {
	return errors.Join(ErrChainTimeout, err)
}
