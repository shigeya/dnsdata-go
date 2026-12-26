package dnssec_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
)

// containmentCases are the rows of draft-zhang-dnssec-wildcard-validation-03
// Appendix A, with the received owner, the Signer's Name and the RRSIG
// Labels field, and whether the RRSIG may authenticate the RRset (§4.1,
// Appendix B; RFC 4035 §5.3.1 for an owner outside the signer and for
// Labels above the owner's label count).
var containmentCases = []struct {
	name          string
	owner, signer string
	labels        uint8
	ok            bool
}{
	{"exact owner", "a.c.example.", "c.example.", 3, true},
	{"wildcard below the signer", "a.c.example.", "c.example.", 2, true},
	{"deeper wildcard below the signer", "a.b.c.example.", "c.example.", 2, true},
	{"wildcard below a higher signer", "a.c.example.", "example.", 1, true},
	{"wildcard above the signer", "a.c.example.", "c.example.", 1, false},
	{"root wildcard from a lower signer", "a.c.example.", "c.example.", 0, false},
	{"labels above the owner", "a.c.example.", "c.example.", 4, false},
	{"wildcard owner queried as itself", "*.c.example.", "c.example.", 2, true},
	{"wildcard directly below the apex", "x.example.", "example.", 1, true},
	{"asterisk-named apex, exact", "*.example.", "*.example.", 1, true},
	{"asterisk-named apex, synthesis from it", "x.*.example.", "*.example.", 1, false},
	{"asterisk-named apex, wildcard below it", "x.*.example.", "*.example.", 2, true},
	{"root apex", ".", ".", 0, true},
	{"root wildcard", "host.", ".", 0, true},
	{"parent-side name", "child.example.", "example.", 2, true},
	{"owner outside the signer", "n.p.test.", "a.p.test.", 2, false},
	{"owner beside the signer, exact labels", "n.p.test.", "a.p.test.", 3, false},
	{"wildcard above the signer's own zone", "n.a.p.test.", "a.p.test.", 1, false},
	{"signer in other case", "www.Example.", "EXAMPLE.", 2, true},
}

// containmentZone holds one P-256 key at signer and one A record at
// owner, signed with the given Labels field (the digest is the one RFC
// 4035 §5.3.2 rebuilds from it, so the signature itself is sound).
func containmentZone(t *testing.T, owner, signer string, labels uint8) (*dnssec.Zone, *dnssec.RRSig) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	z := dnssec.NewZone()
	keyRR, err := z.AddRRFromParts(signer, 3600, "IN", "DNSKEY",
		"257 3 13 "+base64.StdEncoding.EncodeToString(encodeECDSAKeyData(t, &priv.PublicKey, 32)))
	if err != nil {
		t.Fatal(err)
	}
	key := keyRR.Handler().(*dnssec.DNSKey)
	key.SetPrivateKey(priv)
	if _, err := z.AddRRFromParts(owner, 300, "IN", "A", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	sig := dnssec.NewRRSig(nil, owner, 300, types.TypeA, now.Add(-time.Hour).Unix(), now.Add(time.Hour).Unix(), key)
	sig.Labels = labels
	sig.Signer = signer
	digest, err := z.CreateDigestTarget(sig, owner, types.TypeA)
	if err != nil || digest == nil {
		t.Fatalf("digest: %v", err)
	}
	if sig.Signature, err = key.Sign(digest); err != nil {
		t.Fatal(err)
	}
	return z, sig
}

// TestZone_CheckRRSIG_SignerContainment: an RRSIG whose rebuilt owner is
// not at or below its signer is invalid, however sound the signature.
func TestZone_CheckRRSIG_SignerContainment(t *testing.T) {
	for _, c := range containmentCases {
		t.Run(c.name, func(t *testing.T) {
			z, sig := containmentZone(t, c.owner, c.signer, c.labels)
			want := dnssec.SigInvalid
			if c.ok {
				want = dnssec.SigVerified
			}
			got, err := z.CheckRRSIG(c.owner, types.TypeA, sig, dnssec.KeyModeNone)
			if got != want || err != nil {
				t.Errorf("CheckRRSIG(%s, signer %s, labels %d) = %s, %v; want %s, nil",
					c.owner, c.signer, c.labels, got, err, want)
			}
			ok, err := z.VerifyRRSIG(c.owner, types.TypeA, sig, dnssec.KeyModeNone)
			if ok != c.ok || err != nil {
				t.Errorf("VerifyRRSIG = %v, %v; want %v, nil", ok, err, c.ok)
			}
		})
	}
}

// TestZone_FindRRSIGs_SignerCase: the signer filter compares names as
// DNS names (case-insensitively, RFC 4343), not as strings.
func TestZone_FindRRSIGs_SignerCase(t *testing.T) {
	z, sig := containmentZone(t, "www.example.", "Example.", 2)
	if _, err := z.AddRRFromParts("www.example.", 300, "IN", "RRSIG", sig.ValueString()); err != nil {
		t.Fatal(err)
	}
	for _, filter := range []string{"example.", "EXAMPLE.", "Example."} {
		if got := len(z.FindRRSIGs("www.example.", types.TypeA, filter)); got != 1 {
			t.Errorf("FindRRSIGs(signer %q) = %d RRSIGs, want 1", filter, got)
		}
	}
	if got := len(z.FindRRSIGs("www.example.", types.TypeA, "other.example.")); got != 0 {
		t.Errorf("FindRRSIGs(signer other.example.) = %d RRSIGs, want 0", got)
	}
	if ok, err := z.VerifyRRSet("www.example.", types.TypeA, dnssec.KeyModeNone, "example."); !ok || err != nil {
		t.Errorf("VerifyRRSet(signer example.) = %v, %v; want true", ok, err)
	}
}
