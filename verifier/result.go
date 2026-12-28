package verifier

import (
	"time"

	"github.com/shigeya/dnsdata-go/zone"
)

// Result is the outcome of [Verifier.Validate]. It is intentionally
// JSON-friendly (DESIGN.md MUST 10): every field uses primitive types
// or other JSON-friendly structs from this package, and the public
// field tags match the cross-language schema agreed with dnsdata-js.
type Result struct {
	// Verdict is the classification for this query, one of the six
	// [Verdict] values.
	Verdict Verdict `json:"verdict"`

	// Chain enumerates each zone visited from root to the qname's
	// zone, with the keys / DS digests used at each step.
	Chain []ZoneStep `json:"chain"`

	// InsecureAt names the zone where the secure chain broke into an
	// insecure delegation (NSEC proof of no-DS). Empty for non-Insecure
	// verdicts.
	InsecureAt string `json:"insecureAt,omitempty"`

	// InsecureReason is a short, human-readable explanation paired with
	// InsecureAt — e.g. which NSEC/NSEC3 record produced the proof.
	// Empty for non-Insecure verdicts.
	InsecureReason string `json:"insecureReason,omitempty"`

	// NegativeReason is a short, human-readable explanation paired
	// with [VerdictSecureNoData] and [VerdictSecureNXDomain] —
	// e.g. which NSEC/NSEC3 record(s) produced the proof. Empty for
	// other verdicts.
	NegativeReason string `json:"negativeReason,omitempty"`

	// NegativeSOA is the SOA of the zone that produced a
	// [VerdictSecureNoData] or [VerdictSecureNXDomain] answer — after
	// CNAME / DNAME hops, the terminal zone — with the negative-caching
	// TTL it implies (RFC 2308 §5). Set only when the answer carried the
	// SOA and one of its RRSIGs verified under the zone's keys; nil
	// otherwise, which does not change the verdict (the SOA is not part
	// of the denial proof). Always nil for other verdicts.
	NegativeSOA *NegativeSOA `json:"negativeSoa,omitempty"`

	// BogusAt names the zone where validation failed. Empty for
	// non-Bogus verdicts.
	BogusAt string `json:"bogusAt,omitempty"`

	// BogusReason is a short, human-readable explanation paired with
	// BogusAt (e.g. "DS digest mismatch", "RRSIG expired"). Empty for
	// non-Bogus verdicts.
	BogusReason string `json:"bogusReason,omitempty"`

	// ReasonCode is the machine-readable cause of a failing verdict,
	// one of the Code constants ([CodeSigExpired], [CodeNoDS], …). Set
	// whenever the verdict is Bogus or Insecure, and on the
	// Indeterminate Result Validate returns with its error when every
	// signature used an unsupported algorithm
	// ([CodeUnsupportedAlgorithm]). Empty otherwise, including for
	// the secure verdicts. [Result.Err] turns it into an error that
	// wraps the matching sentinel.
	ReasonCode string `json:"reasonCode,omitempty"`

	// Evidence carries the raw records that drove the verdict so
	// downstream consumers (mailsec-probe Signals) can re-render them
	// without re-querying. DESIGN.md MUST 5.
	Evidence Evidence `json:"evidence"`

	// Aliases enumerates every CNAME / DNAME hop the chain walker
	// followed before reaching the terminal qname. Empty when the
	// original qname has the requested rrset (or a negative proof)
	// directly. The terminal qname is the From field of the last
	// step's target, NOT a step itself.
	Aliases []AliasStep `json:"aliases,omitempty"`

	// Wildcard is non-nil when the terminal positive answer was
	// produced by wildcard expansion (RFC 4035 §5.3.4). Carries the
	// reconstructed wildcard owner, the closest encloser, the
	// next-closer name whose non-existence was proven, and the proof
	// source. The verdict on a properly-proven wildcard remains
	// [VerdictSecure]; consumers that need to distinguish "real
	// rrset" from "wildcard-synthesised rrset" check this field.
	Wildcard *WildcardInfo `json:"wildcard,omitempty"`

	// Answer is the RRset that was validated, set only when Verdict is
	// [VerdictSecure]. After CNAME / DNAME hops it is the terminal
	// RRset; for a wildcard answer it is the synthesised RRset at the
	// query name. Consumers should use this rather than querying the
	// name again, so that what they act on is exactly what was
	// validated.
	Answer *Answer `json:"answer,omitempty"`

	// memo holds the lookups of the Validate call that builds this
	// Result, with CutBySigner only; nil once Validate returns.
	memo lookupMemo

	// work is what the Validate call that builds this Result has computed;
	// nil once Validate returns.
	work *work
}

// remember adds the records of a lookup to the memo, when there is one.
func (r *Result) remember(key lookupKey, records []*zone.ResourceRecord) {
	if r.memo != nil {
		r.memo[key] = records
	}
}

// Answer is a validated RRset with the signatures that verified it.
type Answer struct {
	Name       string            `json:"name"`
	Type       uint16            `json:"type"`
	Records    []AnswerRecord    `json:"records"`
	Signatures []AnswerSignature `json:"signatures"`
}

// AnswerRecord is one record of a validated RRset. RData is the RDATA
// octets the signature covered (encoded to JSON as base64) and Value their
// presentation form (RFC 3597 `\# …` for types the library does not
// decode), with the letter case of names as received; other text a value
// was received with is not part of it. TTL is the one received, but not
// above the signed original TTL nor the time until the signature expires
// (RFC 4035 §5.3.3).
type AnswerRecord struct {
	Name  string `json:"name"`
	TTL   uint32 `json:"ttl"`
	Class uint16 `json:"class"`
	Type  uint16 `json:"type"`
	Value string `json:"value"`
	RData []byte `json:"rdata"`
}

// AnswerSignature describes an RRSIG over the answer that verified at
// the verifier's clock: who signed it and its validity window (UTC).
type AnswerSignature struct {
	KeyTag     uint16    `json:"keyTag"`
	Algorithm  uint8     `json:"algorithm"`
	Signer     string    `json:"signer"`
	Labels     uint8     `json:"labels"`
	Inception  time.Time `json:"inception"`
	Expiration time.Time `json:"expiration"`
}

// NegativeSOA is the signature-verified SOA behind a secure negative
// answer. TTL is the SOA record's TTL, bounded as
// [AnswerRecord.TTL] is; Minimum is the SOA's MINIMUM field; NegativeTTL
// is the smaller of the two, how long the negative answer may be
// cached (RFC 2308 §5).
type NegativeSOA struct {
	Zone        string `json:"zone"`
	TTL         uint32 `json:"ttl"`
	Minimum     uint32 `json:"minimum"`
	NegativeTTL uint32 `json:"negativeTtl"`
}

// WildcardInfo describes a wildcard-synthesised positive answer.
//
// Source is the reconstructed wildcard owner the validator used for
// digest computation (e.g. "*.example.com."). ClosestEncloser is the
// deepest ancestor of the qname that exists in the zone (the same
// labels that, prefixed with "*.", form the wildcard owner).
// NextCloser is the closest-encloser's child along qname's path —
// the name whose non-existence the validator just proved via NSEC or
// NSEC3.
type WildcardInfo struct {
	Source          string `json:"source"`
	ClosestEncloser string `json:"closestEncloser"`
	NextCloser      string `json:"nextCloser"`
	ProofReason     string `json:"proofReason"`
}

// AliasStep records one CNAME or DNAME hop encountered during
// resolution. Each hop is a signed redirect from a name in a zone to
// a target name (possibly in a different zone), reified for both
// audit and for downstream consumers that want to render the journey.
type AliasStep struct {
	// Type is "cname" or "dname".
	Type string `json:"type"`

	// From is the owner of the signed alias record: the CNAME owner
	// (which is the name queried in this hop) or the DNAME owner (an
	// ancestor of it). The name queried in a hop is the original qname
	// for the first hop and the previous hop's Target after that.
	From string `json:"from"`

	// Target is the rewritten name the chain walker continues with
	// after this hop.
	Target string `json:"target"`

	// Zone is the zone that signed this alias record.
	Zone string `json:"zone"`

	// TTL is the TTL of the signed CNAME or DNAME record (the smallest,
	// should the RRset hold several), bounded as [AnswerRecord.TTL] is.
	// For a DNAME hop it
	// is the DNAME's TTL, not that of the CNAME synthesised from it.
	TTL uint32 `json:"ttl"`

	// Verdict is the classification of this hop in isolation —
	// useful for callers that want to know exactly which hop turned
	// Insecure or Bogus when the final verdict is the worst-of.
	Verdict Verdict `json:"verdict"`

	// Wildcard is non-nil when this hop's CNAME or DNAME record was
	// synthesised from a wildcard (RFC 4592 §3.3.3), detected and proven
	// as for [Result.Wildcard], which describes only the terminal answer.
	// A synthesised alias record whose next-closer name is not proven
	// absent makes the hop Bogus ([CodeWildcardProofMissing]) and is not
	// followed.
	Wildcard *WildcardInfo `json:"wildcard,omitempty"`
}

// ZoneStep summarises one zone on the chain.
type ZoneStep struct {
	// Zone is the zone name including the trailing dot (e.g. "com.").
	Zone string `json:"zone"`

	// DNSKEYs lists the DNSKEY (key-tag, algorithm, KSK/ZSK flag) of
	// every key seen in this zone, in zone-file order.
	DNSKEYs []KeySummary `json:"dnskeys,omitempty"`

	// DSDigests lists every DS digest that authorised the descent
	// into this zone. Empty for the root step.
	DSDigests []DSSummary `json:"dsDigests,omitempty"`

	// SignedBy carries the (key-tag, algorithm) pair of the DNSKEY
	// that verified the DNSKEY rrset at this zone (the KSK). Empty if
	// validation did not reach this step, including on the step of the
	// zone where a Bogus chain failed.
	SignedBy *KeySummary `json:"signedBy,omitempty"`

	// Signatures lists the outcome of every RRSIG examined for this
	// zone, in the order checked: the DS rrset that authorised the
	// descent into the zone (signed by the parent; none for the root),
	// the zone's DNSKEY rrset, then the positive rrsets the walker
	// verified in the zone (the answer, CNAME and DNAME rrsets). The
	// NSEC / NSEC3 records of denial proofs are not listed. A Bogus
	// chain ends with a step for the zone where it failed, holding the
	// checks that failed (DS and DNSKEY lists may then be partial).
	Signatures []SigCheck `json:"signatures,omitempty"`
}

// SigCheck is the outcome of checking one RRSIG. Result is one of
// [SigVerified], [SigExpired], [SigNotYetValid],
// [SigUnsupportedAlgorithm], [SigNoMatchingKey], [SigInvalid]; the
// classification is the one [dnssec.Zone.CheckRRSIG] makes, shared with
// [Result.ReasonCode].
//
// An RRSIG over the DNSKEY rrset is [SigVerified] only when its signature
// verifies under a key that matches a DS (or a trust anchor); one made by
// any other key of the zone is [SigNoMatchingKey].
type SigCheck struct {
	// Name and RRType identify the covered rrset (RRType is the RRSIG's
	// type covered).
	Name   string `json:"name"`
	RRType uint16 `json:"rrType"`

	KeyTag    uint16 `json:"keyTag"`
	Algorithm uint8  `json:"algorithm"`
	Signer    string `json:"signer"`

	// Inception and Expiration are the RRSIG's validity window (UTC).
	Inception  time.Time `json:"inception"`
	Expiration time.Time `json:"expiration"`

	Result string `json:"result"`
}

// KeySummary identifies a DNSKEY without exposing the raw key bytes
// (those live in Evidence).
type KeySummary struct {
	KeyTag    uint16 `json:"keyTag"`
	Algorithm uint8  `json:"algorithm"`
	SEP       bool   `json:"sep"`
}

// DSSummary identifies a DS record without exposing the raw digest
// bytes (those live in Evidence).
type DSSummary struct {
	KeyTag     uint16 `json:"keyTag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digestType"`
}

// Evidence carries the raw textual rrset values used during
// validation. Each entry is a presentation-form rrset (the same
// string a zone file would contain). Keeping presentation form rather
// than parsed handlers means the caller can JSON-serialise Result
// without writing custom marshallers for every handler type.
//
// No map of a Result is nil: in JSON, one without records is {} (UF-040).
type Evidence struct {
	// DNSKEYs maps zone name → list of DNSKEY presentation values.
	DNSKEYs map[string][]string `json:"dnskeys"`

	// DSes maps zone name → list of DS presentation values.
	DSes map[string][]string `json:"dses"`

	// RRSIGs maps "<name>/<rrtype>" → list of RRSIG presentation
	// values, where rrtype is the type the RRSIG covers (its first
	// field; UF-012). The composite key keeps signatures separable per
	// rrset so consumers can re-render them in their original context.
	RRSIGs map[string][]string `json:"rrsigs"`
}
