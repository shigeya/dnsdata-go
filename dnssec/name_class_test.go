package dnssec_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
)

// An NSEC3 hash is over the canonical form of the name (RFC 5155 §5): the
// case of its letters, an escape and the final dot do not change it.
func TestComputeNSEC3Hash_SpellingOfTheName(t *testing.T) {
	salt := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	want, err := dnssec.ComputeNSEC3Hash("ns1.example.", 1, 12, salt)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"NS1.EXAMPLE.", "Ns1.eXample.", "ns1.example", `\110s1.example.`, `\078s1.example.`} {
		got, err := dnssec.ComputeNSEC3Hash(name, 1, 12, salt)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %x, %v; want %x", name, got, err, want)
		}
	}
	if other, err := dnssec.ComputeNSEC3Hash("ns1x.example.", 1, 12, salt); err != nil || bytes.Equal(other, want) {
		t.Errorf("another name: %x, %v", other, err)
	}
}

// Records of two classes at one name are not one RRset (RFC 2181 §5): there
// is nothing to sign, and no signature covers them.
func TestZone_MixedClasses(t *testing.T) {
	const owner, signer = "www.example.", "example."
	z, sig := containmentZone(t, owner, signer, 2)
	if s, err := z.CheckRRSIG(owner, types.TypeA, sig, dnssec.KeyModeNone); s != dnssec.SigVerified || err != nil {
		t.Fatalf("one class: %s, %v", s, err)
	}
	if _, err := z.AddRRFromParts(owner, 300, types.ClassCHAOS, "A", "192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	if s, err := z.CheckRRSIG(owner, types.TypeA, sig, dnssec.KeyModeNone); s != dnssec.SigInvalid || err != nil {
		t.Errorf("two classes: CheckRRSIG = %s, %v, want invalid", s, err)
	}
	key := z.FindDNSKey(signer, 0)
	if rr, err := z.SignRR(owner, 300, types.TypeA, key, sig.Inception, sig.Expire); rr != nil || err != nil {
		t.Errorf("two classes: SignRR = %v, %v, want none", rr, err)
	}
}

// An RRSIG is over an RRset of its own class (RFC 4035 §5.3.1).
func TestZone_FindRRSIGs_OtherClass(t *testing.T) {
	const owner, signer = "www.example.", "example."
	z, sig := containmentZone(t, owner, signer, 2)
	if _, err := z.AddRRFromParts(owner, 300, "IN", "RRSIG", sig.ValueString()); err != nil {
		t.Fatal(err)
	}
	if sigs := z.FindRRSIGs(owner, types.TypeA, signer); len(sigs) != 1 {
		t.Fatalf("of class IN: %d RRSIGs, want 1", len(sigs))
	}
	z.FindRRSet(owner, types.TypeRRSIG)[0].Class = types.ClassCHAOS
	if sigs := z.FindRRSIGs(owner, types.TypeA, signer); len(sigs) != 0 {
		t.Errorf("of class CH: %d RRSIGs, want none", len(sigs))
	}
	if ok, err := z.VerifyRRSet(owner, types.TypeA, dnssec.KeyModeNone, signer); ok || err != nil {
		t.Errorf("of class CH: VerifyRRSet = %v, %v, want false", ok, err)
	}
}

// rsaKeyData is pub in the form of RFC 3110 §2.
func rsaKeyData(pub *rsa.PublicKey) []byte {
	e := big.NewInt(int64(pub.E)).Bytes()
	return append(append([]byte{byte(len(e))}, e...), pub.N.Bytes()...)
}

// A key above 4096 bits is not used, whether the signature is right or not.
func TestDNSKey_VerifyRSAModulusSize(t *testing.T) {
	for _, tc := range []struct {
		bits int
		want bool
	}{{4096, true}, {4104, false}} {
		priv, err := rsa.GenerateKey(rand.Reader, tc.bits)
		if err != nil {
			t.Fatal(err)
		}
		z := dnssec.NewZone()
		rr, err := z.AddRRFromParts("example.", 3600, "IN", "DNSKEY",
			"256 3 8 "+base64.StdEncoding.EncodeToString(rsaKeyData(&priv.PublicKey)))
		if err != nil {
			t.Fatal(err)
		}
		key := rr.Handler().(*dnssec.DNSKey)
		key.SetPrivateKey(priv)
		sig, err := key.Sign([]byte("data"))
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := key.Verify([]byte("data"), sig); ok != tc.want || err != nil {
			t.Errorf("%d bits: Verify = %v, %v, want %v", tc.bits, ok, err, tc.want)
		}
	}
}
