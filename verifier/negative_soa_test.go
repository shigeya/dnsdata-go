package verifier_test

import (
	"context"
	"testing"
	"time"

	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

// soaShape says what the negative answer in a NegativeSOA test carries.
type soaShape int

const (
	soaAbsent   soaShape = iota // no SOA in the answer
	soaSigned                   // SOA with a valid RRSIG
	soaTampered                 // SOA whose only RRSIG does not verify
)

const soaRDataPrefix = "ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 "

// negativeSOAFixture is a signed root → com. → example.com. chain in
// which www.example.com. owns only an A record (so AAAA is NODATA) and
// alias.example.com. is a CNAME to it.
type negativeSOAFixture struct {
	resp map[lookupKey][]*zone.ResourceRecord
	root *signedZone
	leaf *signedZone
}

func newNegativeSOAFixture(t *testing.T, soaTTL uint32, soaValue string, shape soaShape) negativeSOAFixture {
	t.Helper()
	inception := time.Now().Add(-1 * time.Hour).Unix()
	expire := time.Now().Add(24 * time.Hour).Unix()

	root := newSignedZone(t, ".", inception, expire)
	com := newSignedZone(t, "com.", inception, expire)
	leaf := newSignedZone(t, "example.com.", inception, expire)
	addAndSignDS(t, root, "com.", com.key, inception, expire)
	addAndSignDS(t, com, "example.com.", leaf.key, inception, expire)

	leaf.addSignedRR(t, "www.example.com.", 300, types.TypeA, "192.0.2.1", inception, expire)
	leaf.addSignedRR(t, "www.example.com.", 300, types.TypeNSEC, "z.example.com. A RRSIG NSEC", inception, expire)
	leaf.addSignedRR(t, "alias.example.com.", 300, types.TypeCNAME, "www.example.com.", inception, expire)

	negative := rrsetWithSigs(leaf.z, "www.example.com.", types.TypeNSEC)
	if shape != soaAbsent {
		leaf.addSignedRR(t, "example.com.", soaTTL, types.TypeSOA, soaValue, inception, expire)
		soa := rrsetWithSigs(leaf.z, "example.com.", types.TypeSOA)
		if shape == soaTampered {
			tamperRRSIG(t, soa[len(soa)-1])
		}
		negative = append(soa, negative...)
	}

	return negativeSOAFixture{
		root: root,
		leaf: leaf,
		resp: map[lookupKey][]*zone.ResourceRecord{
			{".", types.TypeDNSKEY}:                rrsetWithSigs(root.z, ".", types.TypeDNSKEY),
			{"com.", types.TypeDS}:                 rrsetWithSigs(root.z, "com.", types.TypeDS),
			{"com.", types.TypeDNSKEY}:             rrsetWithSigs(com.z, "com.", types.TypeDNSKEY),
			{"example.com.", types.TypeDS}:         rrsetWithSigs(com.z, "example.com.", types.TypeDS),
			{"example.com.", types.TypeDNSKEY}:     rrsetWithSigs(leaf.z, "example.com.", types.TypeDNSKEY),
			{"www.example.com.", types.TypeAAAA}:   negative,
			{"www.example.com.", types.TypeDS}:     nil,
			{"alias.example.com.", types.TypeAAAA}: rrsetWithSigs(leaf.z, "alias.example.com.", types.TypeCNAME),
			{"alias.example.com.", types.TypeDS}:   nil,
		},
	}
}

func (f negativeSOAFixture) validate(t *testing.T, qname string, qtype uint16) *verifier.Result {
	t.Helper()
	v, err := verifier.NewVerifier(
		verifier.WithResolver(&mockResolver{responses: f.resp}),
		verifier.WithTrustAnchors(makeTrustAnchor(t, f.root.key)),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	res, err := v.Validate(context.Background(), qname, qtype)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return res
}

func TestValidate_NegativeSOA(t *testing.T) {
	cases := []struct {
		name    string
		qname   string
		ttl     uint32
		minimum string
		shape   soaShape
		want    *verifier.NegativeSOA
		hopTTLs []uint32
	}{
		{
			name:  "MINIMUM below the SOA TTL bounds the negative TTL",
			qname: "www.example.com.", ttl: 3600, minimum: "300", shape: soaSigned,
			want: &verifier.NegativeSOA{Zone: "example.com.", TTL: 3600, Minimum: 300, NegativeTTL: 300},
		},
		{
			name:  "SOA TTL below MINIMUM bounds the negative TTL",
			qname: "www.example.com.", ttl: 60, minimum: "86400", shape: soaSigned,
			want: &verifier.NegativeSOA{Zone: "example.com.", TTL: 60, Minimum: 86400, NegativeTTL: 60},
		},
		{
			name:  "after a CNAME, the terminal zone's SOA",
			qname: "alias.example.com.", ttl: 3600, minimum: "300", shape: soaSigned,
			want:    &verifier.NegativeSOA{Zone: "example.com.", TTL: 3600, Minimum: 300, NegativeTTL: 300},
			hopTTLs: []uint32{300},
		},
		{
			name:  "no SOA in the answer leaves it nil",
			qname: "www.example.com.", shape: soaAbsent,
		},
		{
			name:  "an SOA whose RRSIG does not verify is not reported",
			qname: "www.example.com.", ttl: 3600, minimum: "300", shape: soaTampered,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newNegativeSOAFixture(t, tc.ttl, soaRDataPrefix+tc.minimum, tc.shape)
			res := f.validate(t, tc.qname, types.TypeAAAA)
			// The SOA never changes the verdict.
			if res.Verdict != verifier.VerdictSecureNoData {
				t.Fatalf("Verdict = %s, want secure-nodata (reason %q)", res.Verdict, res.NegativeReason)
			}
			switch {
			case tc.want == nil && res.NegativeSOA != nil:
				t.Errorf("NegativeSOA = %+v, want nil", *res.NegativeSOA)
			case tc.want != nil && res.NegativeSOA == nil:
				t.Errorf("NegativeSOA = nil, want %+v", *tc.want)
			case tc.want != nil && *res.NegativeSOA != *tc.want:
				t.Errorf("NegativeSOA = %+v, want %+v", *res.NegativeSOA, *tc.want)
			}
			if len(res.Aliases) != len(tc.hopTTLs) {
				t.Fatalf("Aliases = %+v, want %d hop(s)", res.Aliases, len(tc.hopTTLs))
			}
			for i, ttl := range tc.hopTTLs {
				if res.Aliases[i].TTL != ttl {
					t.Errorf("Aliases[%d].TTL = %d, want %d", i, res.Aliases[i].TTL, ttl)
				}
			}
		})
	}
}

// TestValidate_NegativeSOA_NilOnPositiveAnswer: a positive answer
// leaves NegativeSOA nil even when the response carries a signed SOA.
func TestValidate_NegativeSOA_NilOnPositiveAnswer(t *testing.T) {
	f := newNegativeSOAFixture(t, 3600, soaRDataPrefix+"300", soaSigned)
	f.resp[lookupKey{"www.example.com.", types.TypeA}] = append(
		rrsetWithSigs(f.leaf.z, "www.example.com.", types.TypeA),
		rrsetWithSigs(f.leaf.z, "example.com.", types.TypeSOA)...)
	res := f.validate(t, "www.example.com.", types.TypeA)
	if res.Verdict != verifier.VerdictSecure {
		t.Fatalf("Verdict = %s, want secure", res.Verdict)
	}
	if res.NegativeSOA != nil {
		t.Errorf("NegativeSOA = %+v, want nil", *res.NegativeSOA)
	}
}
