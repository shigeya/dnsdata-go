package verifier

import (
	"context"
	"slices"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/zone"
)

// CutDiscovery selects how [Verifier.Validate] finds the zone cuts between
// the root and the query name (UP-026). Set it with [WithCutDiscovery].
type CutDiscovery int

const (
	// CutByLabel, the default, asks for the DS of every name from the top
	// label down to the query name, and treats a name without DS (and
	// without a proof that a delegation there is insecure) as no cut.
	CutByLabel CutDiscovery = iota
	// CutBySigner first asks for the answer, takes the zone that signed
	// it from its RRSIG signer name, and climbs to the root through the
	// signer names of the DS RRsets, so it asks for the DS of the actual
	// zone cuts only. The names found are only where to look: the chain is
	// then verified from the root down as with CutByLabel, and the verdict
	// and Result.Chain are the same but for two kinds of query. One of type
	// DS at a signed delegation is Secure here and Bogus with CutByLabel.
	// One of type RRSIG or * that a wildcard CNAME in an Opt-Out span
	// answers is Insecure with CutByLabel, and Bogus or Indeterminate here.
	//
	// When the answer or a DS RRset on the way gives no usable signer (an unsigned answer, which may lie below
	// an insecure delegation, among others) it falls back to CutByLabel
	// and emits [StepCutFallback]. Result.Evidence then holds no denial
	// records of the DS queries at names that are not cuts. Below the
	// signer's zone, the names CutByLabel would ask the DS of are tested
	// against the denial records the answer carried, so an Opt-Out span
	// there still makes the verdict Insecure (RFC 5155 §9.2); such an
	// Insecure Result's Evidence also holds the answer and its RRSIGs,
	// which CutByLabel stops before asking for.
	CutBySigner
)

// Reasons for falling back from [CutBySigner] to [CutByLabel], the Detail
// of a [StepCutFallback] event.
const (
	// CutFallbackUnsigned: the answer carries no RRSIG to take a signer from.
	CutFallbackUnsigned = "unsigned"
	// CutFallbackSignerMismatch: the RRSIGs of the answer name more than
	// one signer.
	CutFallbackSignerMismatch = "signer-mismatch"
	// CutFallbackSignerNotAncestor: the signer is neither the query name
	// nor one of its ancestors.
	CutFallbackSignerNotAncestor = "signer-not-ancestor"
	// CutFallbackDSChain: climbing from the signer, a DS RRset is missing,
	// has no RRSIG, names more than one signer, or is signed by a zone
	// that is not a proper ancestor of its owner.
	CutFallbackDSChain = "ds-chain"
	// CutFallbackDepth: the climb took more steps than the query name has
	// labels.
	CutFallbackDepth = "depth"
)

// WithCutDiscovery selects how zone cuts are found; the default is
// [CutByLabel].
func WithCutDiscovery(m CutDiscovery) Option {
	return func(v *Verifier) { v.cutDiscovery = m }
}

// lookupKey names one resolver lookup.
type lookupKey struct {
	name  string
	qtype uint16
}

// lookupMemo holds the records of the lookups made during one Validate
// call, so that a name asked for while finding the cuts is not asked for
// again when the chain is verified. Unlike a [Cache] it lives only for the
// call. It is used with [CutBySigner] only.
type lookupMemo map[lookupKey][]*zone.ResourceRecord

// zoneNames returns the zone cuts below the root to descend through:
// those found from the signers with [CutBySigner], from the top down, or
// every name from the top label down to qname otherwise. bySigner is true
// in the first case. It reports a fallback with [StepCutFallback].
func (v *Verifier) zoneNames(ctx context.Context, qname string, qtype uint16, result *Result) (names []string, bySigner bool, err error) {
	if v.cutDiscovery != CutBySigner {
		return descendantZones(qname), false, nil
	}
	cuts, fallback, err := v.discoverCuts(ctx, qname, qtype, result)
	if err != nil {
		return nil, false, err
	}
	if fallback != "" {
		v.emit(StepCutFallback, qname, fallback)
		return descendantZones(qname), false, nil
	}
	return cuts, true, nil
}

// insecureBelow stands in, with [CutBySigner], for the DS lookups the label
// walk makes at the names below the signer's zone down to qname: each of
// them, from the top down, gets the same no-DS test (RFC 4035 §5.4,
// RFC 5155 §8.9, §9.2), against the denial records the answer carried
// into zone. A name covered by an Opt-Out NSEC3, or shown to be a
// delegation without DS, makes the hop Insecure there, as the label walk
// would; otherwise it returns nil.
func (v *Verifier) insecureBelow(zone *dnssec.Zone, zoneName, qname string, result *Result) *hopOutcome {
	below := zoneName == "."
	for _, name := range descendantZones(qname) {
		if !below {
			below = dnssec.EqualCanonicalNames(name, zoneName)
			continue
		}
		if d := v.noDSDescent(zone, zoneName, name, result); d.status == descendInsecure {
			return &hopOutcome{
				Verdict:        VerdictInsecure,
				InsecureAt:     name,
				InsecureReason: result.InsecureReason,
				ReasonCode:     d.code,
			}
		}
	}
	return nil
}

// discoverCuts finds the zone cuts above qname from signer names: the
// signer S of the answer to (qname, qtype), then the signer of the DS
// RRset of each zone found, up to the root. It returns them from the top
// down, without the root, or the reason to fall back. Nothing here is
// trusted: the records go to the call's memo only, and are verified when
// the chain is walked.
func (v *Verifier) discoverCuts(ctx context.Context, qname string, qtype uint16, result *Result) ([]string, string, error) {
	answer, err := v.fetchRecords(ctx, qname, qtype, result)
	if err != nil {
		return nil, "", err
	}
	signer, fallback := v.answerSigner(answer, qname, qtype)
	if fallback != "" {
		return nil, fallback, nil
	}
	if !slices.ContainsFunc(ancestorsOf(qname), func(a string) bool { return dnssec.EqualCanonicalNames(a, signer) }) {
		return nil, CutFallbackSignerNotAncestor, nil
	}
	maxSteps := len(ancestorsOf(qname))
	var upward []string
	for name := signer; name != "."; {
		if len(upward) >= maxSteps {
			return nil, CutFallbackDepth, nil
		}
		upward = append(upward, name)
		ds, err := v.fetchRecords(ctx, name, types.TypeDS, result)
		if err != nil {
			return nil, "", err
		}
		parent, ok := v.dsSigner(ds, name)
		if !ok {
			return nil, CutFallbackDSChain, nil
		}
		name = parent
	}
	slices.Reverse(upward)
	return upward, "", nil
}

// answerSigner returns the one signer of the RRSIGs that cover the answer
// to (qname, qtype): those over the qtype RRset at qname; else over a
// CNAME at qname; else over a DNAME at a proper ancestor of qname (the
// CNAME synthesised from it has none); else, for a negative answer, over
// the SOA, signed by the SOA's own zone. RRSIGs over other owners'
// records, such as the target RRset a recursive resolver adds after an
// alias, are not looked at. Neither are the RRSIGs of NSEC / NSEC3
// records: a referral carries the parent's NSEC (with no SOA), and taking
// its signer would end the walk above the cut.
func (v *Verifier) answerSigner(records []*zone.ResourceRecord, qname string, qtype uint16) (string, string) {
	sigs := v.rrsigsOf(records)
	ancestors := ancestorsOf(qname)[1:]
	matchers := []func(rr *zone.ResourceRecord, s *dnssec.RRSig) bool{
		func(rr *zone.ResourceRecord, s *dnssec.RRSig) bool {
			return s.TypeCovered == qtype && dnssec.EqualCanonicalNames(rr.Label, qname)
		},
		func(rr *zone.ResourceRecord, s *dnssec.RRSig) bool {
			return s.TypeCovered == types.TypeCNAME && dnssec.EqualCanonicalNames(rr.Label, qname)
		},
		func(rr *zone.ResourceRecord, s *dnssec.RRSig) bool {
			return s.TypeCovered == types.TypeDNAME &&
				slices.ContainsFunc(ancestors, func(a string) bool { return dnssec.EqualCanonicalNames(a, rr.Label) })
		},
		func(rr *zone.ResourceRecord, s *dnssec.RRSig) bool {
			return s.TypeCovered == types.TypeSOA && dnssec.EqualCanonicalNames(rr.Label, s.Signer)
		},
	}
	for _, match := range matchers {
		signers := signersWhere(sigs, match)
		switch len(signers) {
		case 0:
			continue
		case 1:
			return signers[0], ""
		default:
			return "", CutFallbackSignerMismatch
		}
	}
	return "", CutFallbackUnsigned
}

// dsSigner returns the zone that signed the DS RRset of name in records,
// when there is a DS, every RRSIG over it names the same signer, and that
// signer is a proper ancestor of name.
func (v *Verifier) dsSigner(records []*zone.ResourceRecord, name string) (string, bool) {
	hasDS := slices.ContainsFunc(records, func(rr *zone.ResourceRecord) bool {
		return rr.Type == types.TypeDS && dnssec.EqualCanonicalNames(rr.Label, name)
	})
	if !hasDS {
		return "", false
	}
	signers := signersWhere(v.rrsigsOf(records), func(rr *zone.ResourceRecord, s *dnssec.RRSig) bool {
		return s.TypeCovered == types.TypeDS && dnssec.EqualCanonicalNames(rr.Label, name)
	})
	if len(signers) != 1 {
		return "", false
	}
	parent := signers[0]
	isProper := slices.ContainsFunc(ancestorsOf(name)[1:], func(a string) bool { return dnssec.EqualCanonicalNames(a, parent) })
	return parent, isProper
}

// signedRR is an RRSIG record with its parsed value.
type signedRR struct {
	rr  *zone.ResourceRecord
	sig *dnssec.RRSig
}

// rrsigsOf returns the RRSIG records of records that parse.
func (v *Verifier) rrsigsOf(records []*zone.ResourceRecord) []signedRR {
	var out []signedRR
	for _, rr := range records {
		if rr.Type != types.TypeRRSIG {
			continue
		}
		if sig, ok := rr.HandlerFrom(v.registry).(*dnssec.RRSig); ok {
			out = append(out, signedRR{rr: rr, sig: sig})
		}
	}
	return out
}

// signersWhere returns the distinct signer names (normalised) of the
// RRSIGs that match, in the order first seen.
func signersWhere(sigs []signedRR, match func(*zone.ResourceRecord, *dnssec.RRSig) bool) []string {
	var out []string
	for _, s := range sigs {
		if !match(s.rr, s.sig) {
			continue
		}
		name := normalizeQName(s.sig.Signer)
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}
