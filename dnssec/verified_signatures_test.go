package dnssec

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/zone"
)

// signedData is data with a signature over it that verifies under key.
type signedData struct {
	key             *DNSKey
	data, signature []byte
}

// signingKey returns a key of algorithm with its private key.
func signingKey(t *testing.T, algorithm uint8) *DNSKey {
	t.Helper()
	fail := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	ofCurve := func(c elliptic.Curve) (any, []byte) {
		priv, err := ecdsa.GenerateKey(c, rand.Reader)
		fail(err)
		pub, err := priv.PublicKey.ECDH()
		fail(err)
		return priv, pub.Bytes()[1:]
	}
	var priv any
	var data []byte
	switch algorithm {
	case types.AlgoED25519:
		pub, p, err := ed25519.GenerateKey(rand.Reader)
		fail(err)
		priv, data = p, pub
	case types.AlgoECDSAP256SHA256:
		priv, data = ofCurve(elliptic.P256())
	case types.AlgoECDSAP384SHA384:
		priv, data = ofCurve(elliptic.P384())
	default:
		p, err := rsa.GenerateKey(rand.Reader, 2048)
		fail(err)
		e := big.NewInt(int64(p.E)).Bytes()
		priv, data = p, slices.Concat([]byte{byte(len(e))}, e, p.N.Bytes())
	}
	k := NewDNSKey(nil, 256, 3, algorithm, data)
	k.SetPrivateKey(priv)
	return k
}

func sign(t *testing.T, k *DNSKey, data []byte) signedData {
	t.Helper()
	signature, err := k.Sign(data)
	if err != nil {
		t.Fatal(err)
	}
	return signedData{k, data, signature}
}

func (d signedData) name() signatureName {
	return nameOfSignature(d.key, sha256.Sum256(d.data), d.signature)
}

// verify checks d with what v remembers.
func (d signedData) verify(v *VerifiedSignatures) (bool, error) {
	return v.verifyWith(d.data, d.signature)(d.key)
}

var signingAlgorithms = []uint8{
	types.AlgoRSASHA1, types.AlgoRSASHA1NSEC3SHA1, types.AlgoRSASHA256, types.AlgoRSASHA512,
	types.AlgoECDSAP256SHA256, types.AlgoECDSAP384SHA384, types.AlgoED25519,
}

func TestVerifiedSignatures_RemembersWhatVerifies(t *testing.T) {
	for _, algorithm := range signingAlgorithms {
		d := sign(t, signingKey(t, algorithm), []byte("data"))
		v := NewVerifiedSignatures()
		for range 2 {
			if ok, err := d.verify(v); !ok || err != nil {
				t.Errorf("algorithm %d: %v, %v; want it to verify", algorithm, ok, err)
			}
			if !v.has(d.name()) || v.Len() != 1 {
				t.Errorf("algorithm %d: remembered %v of %d, want the only one", algorithm, v.has(d.name()), v.Len())
			}
		}
	}
}

// A signature that v holds is not computed: one that does not verify does
// once its name is put there, which no exported function can do.
func TestVerifiedSignatures_DoesNotComputeAgain(t *testing.T) {
	d := sign(t, signingKey(t, types.AlgoED25519), []byte("data"))
	d.signature[0] ^= 1
	v := NewVerifiedSignatures()
	if ok, _ := d.verify(v); ok {
		t.Fatal("a broken signature verifies")
	}
	v.add(d.name())
	if ok, err := d.verify(v); !ok || err != nil {
		t.Errorf("%v, %v; want the signature held to be taken as it is", ok, err)
	}
}

// Every bit of the key, the data and the signature, and every algorithm,
// counts: what differs in one is not the signature held.
func TestVerifiedSignatures_OtherContentIsNotHeld(t *testing.T) {
	for _, algorithm := range []uint8{types.AlgoED25519, types.AlgoECDSAP256SHA256, types.AlgoRSASHA256} {
		d := sign(t, signingKey(t, algorithm), []byte("some data"))
		v := NewVerifiedSignatures()
		if ok, _ := d.verify(v); !ok {
			t.Fatal("the signature does not verify")
		}
		check := func(what string, other signedData) {
			t.Helper()
			if v.has(other.name()) {
				t.Errorf("algorithm %d: held with %s", algorithm, what)
			}
			got, gotErr := other.verify(v)
			want, wantErr := other.key.Verify(other.data, other.signature)
			if got != want || fmt.Sprint(gotErr) != fmt.Sprint(wantErr) {
				t.Errorf("algorithm %d, %s: %v, %v; want %v, %v", algorithm, what, got, gotErr, want, wantErr)
			}
		}
		withKey := func(algorithm uint8, data []byte) *DNSKey { return NewDNSKey(nil, 256, 3, algorithm, data) }
		for bit := range len(d.key.KeyData) * 8 {
			check(fmt.Sprintf("bit %d of the key changed", bit), signedData{withKey(algorithm, flipped(d.key.KeyData, bit)), d.data, d.signature})
		}
		for bit := range len(d.data) * 8 {
			check(fmt.Sprintf("bit %d of the data changed", bit), signedData{d.key, flipped(d.data, bit), d.signature})
		}
		for bit := range len(d.signature) * 8 {
			check(fmt.Sprintf("bit %d of the signature changed", bit), signedData{d.key, d.data, flipped(d.signature, bit)})
		}
		for other := range 256 {
			if uint8(other) != algorithm {
				check(fmt.Sprintf("algorithm %d", other), signedData{withKey(uint8(other), d.key.KeyData), d.data, d.signature})
			}
		}
	}
}

func flipped(b []byte, bit int) []byte {
	out := bytes.Clone(b)
	out[bit/8] ^= 1 << (bit % 8)
	return out
}

// The same octets split otherwise between the key, the data and the
// signature are another name.
func TestNameOfSignature_WhereThePartsEnd(t *testing.T) {
	const size = 6
	octets := bytes.Repeat([]byte{0}, size)
	seen := map[signatureName]string{}
	for i := range size + 1 {
		for j := i; j <= size; j++ {
			d := signedData{NewDNSKey(nil, 256, 3, 0, octets[:i]), octets[i:j], octets[j:]}
			parts := fmt.Sprintf("%d, %d and %d octets", i, j-i, size-j)
			if other, twice := seen[d.name()]; twice {
				t.Errorf("%s and %s have the same name", parts, other)
			}
			seen[d.name()] = parts
		}
	}
	// A key that ends like a digest, with the signature that begins with one.
	digest := sha256.Sum256([]byte("data"))
	long := NewDNSKey(nil, 256, 3, 0, slices.Concat([]byte{1}, digest[:]))
	short := NewDNSKey(nil, 256, 3, 0, []byte{1})
	if nameOfSignature(long, digest, nil) == nameOfSignature(short, digest, digest[:]) {
		t.Error("octets moved from the key to the signature give the same name")
	}
	// The octets of the two are the same but for the length of the key.
	other := sha256.Sum256([]byte("other data"))
	length := func(n int) []byte { return binary.BigEndian.AppendUint64(nil, uint64(n)) }
	signature := slices.Concat(other[:], length(1), []byte{9})
	longer := NewDNSKey(nil, 256, 3, 0, slices.Concat(short.KeyData, digest[:], length(len(signature))))
	if nameOfSignature(short, digest, signature) == nameOfSignature(longer, other, []byte{9}) {
		t.Error("the name does not say where the key ends")
	}
}

// padded is the RSA key k with zeros before its exponent, octets long in all:
// another form of the same key.
func padded(k *DNSKey, octets int) *DNSKey {
	exponentOctets := int(k.KeyData[0])
	exponent, modulus := k.KeyData[1:1+exponentOctets], k.KeyData[1+exponentOctets:]
	size := octets - 3 - len(modulus)
	return NewDNSKey(nil, 256, 3, k.Algorithm, slices.Concat([]byte{0, byte(size >> 8), byte(size)},
		make([]byte, size-exponentOctets), exponent, modulus))
}

// The largest signature is that of an RSA key of 4096 bits, and the largest
// key one whose exponent has 4096 bits too. For larger ones nothing is looked
// up or remembered.
func TestVerifiedSignatures_LargestParts(t *testing.T) {
	for _, tc := range []struct {
		keyOctets, signatureOctets int
		wantUsed                   bool
	}{{1027, 512, true}, {1028, 512, false}, {1027, 513, false}} {
		key := NewDNSKey(nil, 256, 3, types.AlgoED25519, make([]byte, tc.keyOctets))
		d := signedData{key, []byte("data"), make([]byte, tc.signatureOctets)}
		v := NewVerifiedSignatures()
		if ok, err := d.verify(v); ok || !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("key of %d octets: %v, %v", tc.keyOctets, ok, err)
		}
		v.add(d.name())
		if ok, _ := d.verify(v); ok != tc.wantUsed {
			t.Errorf("key of %d octets, signature of %d: the signature held is used: %v, want %v", tc.keyOctets, tc.signatureOctets, ok, tc.wantUsed)
		}
	}
	signed := sign(t, signingKey(t, types.AlgoRSASHA256), []byte("data"))
	for octets, wantLen := range map[int]int{1027: 1, 1028: 0} {
		d := signedData{padded(signed.key, octets), signed.data, signed.signature}
		v := NewVerifiedSignatures()
		for range 2 {
			if ok, err := d.verify(v); len(d.key.KeyData) != octets || !ok || err != nil || v.Len() != wantLen {
				t.Errorf("RSA key of %d octets: %v, %v, %d remembered; want it to verify, %d", len(d.key.KeyData), ok, err, v.Len(), wantLen)
			}
		}
	}
}

// What does not verify, and what cannot be checked, is not remembered, and
// has the same outcome the second time.
func TestVerifiedSignatures_FailuresAreNotRemembered(t *testing.T) {
	good := sign(t, signingKey(t, types.AlgoECDSAP256SHA256), []byte("data"))
	keyOf := func(algorithm uint8, data []byte) *DNSKey { return NewDNSKey(nil, 256, 3, algorithm, data) }
	for _, tc := range []struct {
		name    string
		d       signedData
		status  SigStatus
		wantErr error
	}{
		{"broken signature", signedData{good.key, good.data, flipped(good.signature, 9)}, SigInvalid, nil},
		{"short signature", signedData{good.key, good.data, good.signature[1:]}, SigInvalid, ErrInvalidSignature},
		{"malformed key", signedData{keyOf(13, good.key.KeyData[1:]), good.data, good.signature}, SigInvalid, ErrInvalidKey},
		{"unknown algorithm", signedData{keyOf(16, good.key.KeyData), good.data, good.signature}, SigUnsupportedAlgorithm, ErrUnsupportedAlgorithm},
	} {
		v := NewVerifiedSignatures()
		for range 2 {
			status, err := verifyWithAny([]*DNSKey{tc.d.key}, v.verifyWith(tc.d.data, tc.d.signature))
			if status != tc.status || !errors.Is(err, tc.wantErr) || v.Len() != 0 {
				t.Errorf("%s: %s, %v, %d remembered; want %s, %v, none", tc.name, status, err, v.Len(), tc.status, tc.wantErr)
			}
		}
	}
}

// Of several keys with one tag the first gives the status and the error when
// none verifies, and any may verify, with a signature remembered or not.
func TestVerifiedSignatures_SeveralKeys(t *testing.T) {
	d := sign(t, signingKey(t, types.AlgoECDSAP256SHA256), []byte("data"))
	malformed := NewDNSKey(nil, 256, 3, d.key.Algorithm, []byte{1})
	other := signingKey(t, types.AlgoECDSAP256SHA256)
	v := NewVerifiedSignatures()
	for range 2 {
		if status, err := verifyWithAny([]*DNSKey{malformed, other, d.key}, v.verifyWith(d.data, d.signature)); status != SigVerified || err != nil {
			t.Errorf("with the key: %s, %v", status, err)
		}
		if status, err := verifyWithAny([]*DNSKey{malformed, other}, v.verifyWith(d.data, d.signature)); status != SigInvalid || !errors.Is(err, ErrInvalidKey) {
			t.Errorf("without the key: %s, %v", status, err)
		}
	}
}

// Beyond the largest number a signature is computed each time, and those
// remembered before stay.
func TestVerifiedSignatures_Full(t *testing.T) {
	key := signingKey(t, types.AlgoED25519)
	first := sign(t, key, []byte("first"))
	v := NewVerifiedSignatures()
	if ok, _ := first.verify(v); !ok {
		t.Fatal("the signature does not verify")
	}
	for i := range maxVerifiedSignatures - 2 {
		v.add(signatureName(binary.BigEndian.AppendUint64(make([]byte, 24), uint64(i))))
	}
	for i, wantHeld := range []bool{true, false, false} {
		d := sign(t, key, []byte{byte(i)})
		for range 2 {
			if ok, err := d.verify(v); !ok || err != nil {
				t.Errorf("signature %d: %v, %v; want it to verify", i, ok, err)
			}
		}
		if v.has(d.name()) != wantHeld || v.Len() != maxVerifiedSignatures {
			t.Errorf("signature %d: held %v, %d in all; want %v, %d", i, v.has(d.name()), v.Len(), wantHeld, maxVerifiedSignatures)
		}
		broken := signedData{d.key, d.data, flipped(d.signature, 0)}
		if ok, _ := broken.verify(v); ok {
			t.Errorf("signature %d verifies when broken", i)
		}
	}
	if !v.has(first.name()) {
		t.Error("the first signature is not held any more")
	}
}

func TestVerifiedSignatures_Concurrent(t *testing.T) {
	const goroutines, signatures = 16, 40
	key := signingKey(t, types.AlgoED25519)
	all := make([]signedData, signatures)
	for i := range all {
		all[i] = sign(t, key, []byte{byte(i)})
	}
	var v VerifiedSignatures // the zero value is ready to use
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range all {
				d := all[(i+g)%signatures]
				broken := signedData{d.key, d.data, flipped(d.signature, g)}
				if ok, err := d.verify(&v); !ok || err != nil {
					t.Errorf("%v, %v; want it to verify", ok, err)
				}
				if ok, _ := broken.verify(&v); ok {
					t.Error("a broken signature verifies")
				}
			}
		}()
	}
	wg.Wait()
	if v.Len() != signatures {
		t.Errorf("%d remembered, want %d", v.Len(), signatures)
	}
}

// signedA is a zone of an A record at owner, its RRSIG by key, naming
// apex as the signer, and the DNSKEY record published, whose key data and
// algorithm are those of key.
func signedA(t *testing.T, owner, apex string, key *DNSKey, published string) (*Zone, *RRSig) {
	t.Helper()
	reg := zone.NewRegistry()
	RegisterHandlersInto(reg)
	z := NewZone()
	z.SetRegistry(reg)
	if _, err := z.AddRRFromParts(owner, 300, "IN", "A", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	sig := &RRSig{TypeCovered: types.TypeA, Algorithm: key.Algorithm, Labels: rrsigLabels(owner), OriginalTTL: 300,
		Inception: 1000, Expire: 2000, KeyTag: key.KeyTag, Signer: apex}
	target, err := z.CreateDigestTarget(sig, owner, types.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	sig.Signature = sign(t, key, target).signature
	for rrtype, value := range map[string]string{"RRSIG": sig.ValueString(), "DNSKEY": published} {
		at := map[string]string{"RRSIG": owner, "DNSKEY": apex}[rrtype]
		if _, err := z.AddRRFromParts(at, 300, "IN", rrtype, value); err != nil {
			t.Fatal(err)
		}
	}
	return z, sig
}

func dnskeyValue(flags, protocol int, k *DNSKey) string {
	return fmt.Sprintf("%d %d %d %s", flags, protocol, k.Algorithm, base64.StdEncoding.EncodeToString(k.KeyData))
}

// A key without the Zone Key flag and with protocol 4 has the key tag of the
// zone key with the same public key, so all that names a signature is the
// same. Only the check of the flags tells them apart, and it is made with
// the signature remembered too.
func TestVerifiedSignatures_KeyThatIsNotAZoneKey(t *testing.T) {
	const owner, apex = "www.example.", "example."
	key := signingKey(t, types.AlgoECDSAP256SHA256)
	z, sig := signedA(t, owner, apex, key, dnskeyValue(256, 3, key))
	v := NewVerifiedSignatures()
	z.SetVerifiedSignatures(v)
	if s, err := z.CheckRRSIG(owner, types.TypeA, sig, KeyModeNone); s != SigVerified || err != nil || v.Len() != 1 {
		t.Fatalf("the zone key: %s, %v, %d remembered", s, err, v.Len())
	}

	other, _ := signedA(t, owner, apex, key, dnskeyValue(0, 4, key))
	other.SetVerifiedSignatures(v)
	published := other.FindDNSKeys(apex, key.KeyTag, key.Algorithm)
	if len(published) != 1 {
		t.Fatalf("%d keys with the tag of the zone key, want the other one", len(published))
	}
	target, err := other.CreateDigestTarget(sig, owner, types.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if !v.has(signedData{published[0], target, sig.Signature}.name()) {
		t.Fatal("the signature is not the one remembered, so this tests nothing")
	}
	if s, err := other.CheckRRSIG(owner, types.TypeA, sig, KeyModeNone); s != SigNoMatchingKey || err != nil {
		t.Errorf("the other key: %s, %v; want no-matching-key", s, err)
	}
}

// A signature that verifies, by the key of a zone that does not have the
// name, is rejected with the signature remembered too.
func TestVerifiedSignatures_NameOutsideTheZone(t *testing.T) {
	const owner, apex = "www.other.", "example."
	key := signingKey(t, types.AlgoECDSAP256SHA256)
	z, sig := signedA(t, owner, apex, key, dnskeyValue(256, 3, key))
	target, err := z.CreateDigestTarget(sig, owner, types.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifiedSignatures()
	if ok, err := (signedData{key, target, sig.Signature}).verify(v); !ok || err != nil || v.Len() != 1 {
		t.Fatalf("the signature: %v, %v, %d remembered", ok, err, v.Len())
	}
	z.SetVerifiedSignatures(v)
	if s, err := z.CheckRRSIG(owner, types.TypeA, sig, KeyModeNone); s != SigInvalid || err != nil {
		t.Errorf("%s, %v; want invalid", s, err)
	}
}

// The checks before the signature are made each time, with one remembered.
func TestVerifiedSignatures_OtherChecksAreMade(t *testing.T) {
	const owner, apex = "www.example.", "example."
	key := signingKey(t, types.AlgoED25519)
	z, sig := signedA(t, owner, apex, key, dnskeyValue(256, 3, key))
	v := NewVerifiedSignatures()
	z.SetVerifiedSignatures(v)
	at := func(unix int64) { z.SetClock(func() time.Time { return time.Unix(unix, 0) }) }
	check := func(what string, mode KeyVerifyMode, want SigStatus) {
		t.Helper()
		if s, err := z.CheckRRSIG(owner, types.TypeA, sig, mode); s != want || err != nil {
			t.Errorf("%s: %s, %v; want %s", what, s, err, want)
		}
	}
	at(1500)
	check("within the window", KeyModeNone, SigVerified)
	at(2001)
	check("after the window", KeyModeNone, SigExpired)
	at(999)
	check("before the window", KeyModeNone, SigNotYetValid)
	at(2000)
	check("at its end", KeyModeNone, SigVerified)
	check("the key is not authenticated", KeyModeKSK, SigNoMatchingKey)
	z.AddTrustedKey(z.FindDNSKey(apex, key.KeyTag))
	check("the key is trusted", KeyModeKSK, SigVerified)
	if v.Len() != 1 {
		t.Errorf("%d remembered, want 1", v.Len())
	}
	// Another record joins the RRset: other data.
	if _, err := z.AddRRFromParts(owner, 300, "IN", "A", "192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	check("a record added", KeyModeNone, SigInvalid)
}
