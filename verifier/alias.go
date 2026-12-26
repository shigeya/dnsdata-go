package verifier

import (
	"fmt"
	"strings"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/wire"
	"github.com/shigeya/dnsdata-go/zone"
)

// isInvalidAliasTarget reports whether a normalised CNAME / DNAME target
// cannot be chased: the root, which is also what normalizeQName makes of
// an empty or blank value (UF-010). A CNAME to the root is legal on the
// wire but never useful, and treating it as the root would hide an
// empty target, so both are Bogus with CodeAliasTargetInvalid, as in
// dnsdata-js and dnsdata-rs.
func isInvalidAliasTarget(normalised string) bool {
	return normalised == "."
}

// aliasTarget returns the normalised target of rr, a CNAME or DNAME of z:
// the name in the RDATA octets that its RRSIG is checked over, so that no
// other text in the value can lead elsewhere. A value that does not encode
// is returned as it is; its rrset does not verify.
func aliasTarget(z *dnssec.Zone, rr *zone.ResourceRecord) string {
	var b wire.Builder
	if err := rr.WireBodyWith(z.Registry(), &b); err != nil {
		return normalizeQName(rr.Value)
	}
	body := b.Clone()
	if len(body) <= rdLengthOctets {
		return normalizeQName(rr.Value)
	}
	target, err := wire.WireToDomainName(body[rdLengthOctets:])
	if err != nil {
		return normalizeQName(rr.Value)
	}
	return normalizeQName(target)
}

// rdLengthOctets is the size of the RDLENGTH that starts a wire body.
const rdLengthOctets = 2

// tryCNAME looks for a CNAME rrset at qname inside currentZone, verifies
// its signature against currentZone's keys, and packages it as an
// [AliasStep] hop for the outer Validate loop to chase.
//
// Returns (nil, nil, nil) when no CNAME is present — the caller then
// continues with DNAME or negative-proof handling. A CNAME present but
// failing signature verification returns a hop whose Verdict is Bogus
// (and the alias still points at the target, so chasing can stop or
// continue per the worst-of policy).
func (v *Verifier) tryCNAME(currentZone *dnssec.Zone, currentName, qname string, result *Result) (*AliasStep, *hopOutcome, error) {
	rrset := currentZone.FindRRSet(qname, types.TypeCNAME)
	if len(rrset) == 0 {
		return nil, nil, nil
	}

	target := aliasTarget(currentZone, rrset[0])
	if isInvalidAliasTarget(target) {
		return nil, bogusOutcome(qname, "CNAME target is empty", CodeAliasTargetInvalid), nil
	}

	check, err := v.checkRRSet(currentZone, currentName, qname, types.TypeCNAME, dnssec.KeyModeNone, result)
	if err != nil {
		return nil, nil, err
	}
	if !check.ok {
		v.addZoneSigs(result, currentName, check.sigs)
		return nil, bogusOutcome(currentName, fmt.Sprintf("RRSIG over %s/CNAME did not verify", qname), check.code), nil
	}
	wc, failed := v.provenWildcard(currentZone, currentName, qname, types.TypeCNAME, check.sigs, result)
	if failed != nil {
		return nil, failed, nil
	}

	alias := &AliasStep{
		Type:     "cname",
		From:     qname,
		Target:   target,
		Zone:     currentName,
		TTL:      minTTL(rrset),
		Wildcard: wc,
	}
	return alias, &hopOutcome{Verdict: VerdictSecure, Alias: alias}, nil
}

// tryDNAME looks for a DNAME at any proper ancestor of qname inside
// currentZone. RFC 6672 §3 specifies that a DNAME at OWNER rewrites
// every name BELOW (not equal to) owner under the DNAME's target.
//
// Implementation: walk qname's ancestors from longest to shortest;
// the first one carrying a DNAME wins. The synthesised qname is
// strict suffix replacement of OWNER with TARGET.
func (v *Verifier) tryDNAME(currentZone *dnssec.Zone, currentName, qname string, result *Result) (*AliasStep, *hopOutcome, error) {
	ancestors := ancestorsOf(qname)
	for _, anc := range ancestors {
		if dnssec.EqualCanonicalNames(anc, qname) {
			// DNAME at qname itself does not synthesise (RFC 6672 §3.1).
			continue
		}
		rrset := currentZone.FindRRSet(anc, types.TypeDNAME)
		if len(rrset) == 0 {
			continue
		}
		target := aliasTarget(currentZone, rrset[0])
		if isInvalidAliasTarget(target) {
			return nil, bogusOutcome(anc, "DNAME target is empty", CodeAliasTargetInvalid), nil
		}

		check, err := v.checkRRSet(currentZone, currentName, anc, types.TypeDNAME, dnssec.KeyModeNone, result)
		if err != nil {
			return nil, nil, err
		}
		if !check.ok {
			v.addZoneSigs(result, currentName, check.sigs)
			return nil, bogusOutcome(currentName, fmt.Sprintf("RRSIG over %s/DNAME did not verify", anc), check.code), nil
		}
		wc, failed := v.provenWildcard(currentZone, currentName, anc, types.TypeDNAME, check.sigs, result)
		if failed != nil {
			return nil, failed, nil
		}

		synth := synthesiseDNAMETarget(qname, anc, target)
		if synth == "" {
			return nil, bogusOutcome(anc,
				fmt.Sprintf("DNAME at %s could not synthesise target for %s", anc, qname), CodeAliasTargetInvalid), nil
		}
		alias := &AliasStep{
			Type:     "dname",
			From:     anc,
			Target:   synth,
			Zone:     currentName,
			TTL:      minTTL(rrset),
			Wildcard: wc,
		}
		return alias, &hopOutcome{Verdict: VerdictSecure, Alias: alias}, nil
	}
	return nil, nil, nil
}

// synthesiseDNAMETarget rewrites qname per RFC 6672 §5.3.1: the
// labels under owner are appended to the DNAME target.
//
// Example:
//
//	qname = "foo.bar.example.com.", owner = "example.com.",
//	target = "elsewhere.net." → "foo.bar.elsewhere.net."
func synthesiseDNAMETarget(qname, owner, target string) string {
	qLabels := canonLabelsTrim(qname)
	oLabels := canonLabelsTrim(owner)
	tLabels := canonLabelsTrim(target)
	if len(qLabels) <= len(oLabels) {
		return ""
	}
	// qname must end with owner.
	for i := 0; i < len(oLabels); i++ {
		ql := qLabels[len(qLabels)-len(oLabels)+i]
		ol := oLabels[i]
		if ql != ol {
			return ""
		}
	}
	prefix := qLabels[:len(qLabels)-len(oLabels)]
	all := append(append([]string(nil), prefix...), tLabels...)
	return strings.Join(all, ".") + "."
}
