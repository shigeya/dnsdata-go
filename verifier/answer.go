package verifier

import (
	"bytes"
	"fmt"
	"slices"
	"time"

	"github.com/shigeya/dnsdata-go/dnssec"
)

// buildAnswer describes the (qname, qtype) RRset of z, the zone named
// zoneName, which has just verified, with every RRSIG over it by
// zoneName that verifies on its own. It holds what those cover: a record
// received twice, in whatever words, is in it once (RFC 4034 §6.3).
func (v *Verifier) buildAnswer(z *dnssec.Zone, zoneName, qname string, qtype uint16, w *work) (*Answer, error) {
	rrset := z.FindRRSet(qname, qtype)
	sigs := w.sigs.verified(z, zoneName, qname, qtype)
	a := &Answer{Name: qname, Type: qtype, Records: make([]AnswerRecord, 0, len(rrset))}
	for _, rr := range rrset {
		rdata, err := signedRData(z, rr)
		if err != nil {
			return nil, fmt.Errorf("%w: answer %s: %v", ErrVerifier, rr.Label, err)
		}
		if slices.ContainsFunc(a.Records, func(r AnswerRecord) bool { return bytes.Equal(r.RData, rdata) }) {
			continue
		}
		a.Records = append(a.Records, AnswerRecord{
			Name:  signedName(rr.Label),
			TTL:   v.signedTTL(rr.TTL, sigs),
			Class: rr.Class,
			Type:  rr.Type,
			Value: signedValue(rr, rdata),
			RData: rdata,
		})
	}
	for _, s := range sigs {
		sig := s.sig
		a.Signatures = append(a.Signatures, AnswerSignature{
			KeyTag:     sig.KeyTag,
			Algorithm:  sig.Algorithm,
			Signer:     signedName(sig.Signer),
			Labels:     sig.Labels,
			Inception:  time.Unix(sig.Inception, 0).UTC(),
			Expiration: time.Unix(sig.Expire, 0).UTC(),
		})
	}
	return a, nil
}
