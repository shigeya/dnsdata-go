package dnssec

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
)

// maxVerifiedSignatures is the largest number of signatures a
// [VerifiedSignatures] remembers. Validating some hundred names takes a few
// hundred. Each chain is walked from the root, so the signatures of the root
// and the top-level domains, which most names share, are among the first.
const maxVerifiedSignatures = 4096

// The most octets of a signature and of a public key that a
// [VerifiedSignatures] is used with. No DNSSEC algorithm has larger ones: an
// RSA signature is as long as the modulus, and an RSA key is the length of
// the exponent, in up to 3 octets, the exponent and the modulus, each of up
// to 4096 bits (RFC 3110 §2). Larger ones are not hashed: a server can put
// one beside thousands of keys or signatures that take no time to reject.
const (
	maxRSAOctets                 = maxRSAModulusBits / 8
	maxRememberedSignatureOctets = maxRSAOctets
	maxRememberedKeyOctets       = 3 + 2*maxRSAOctets
)

// VerifiedSignatures remembers signatures that verified, so that a set of
// validations that see the same ones, such as those of the root zone, make
// the public-key computation for each once. Create one for the set, give it
// to each [Zone] ([Zone.SetVerifiedSignatures]) or verifier
// (verifier.WithVerifiedSignatures), and drop it with the set.
//
// What it holds is that a signature is one over some data by a key: the
// algorithm, the whole public key, all of the signed data (RFC 4034
// §3.1.8.1) and the whole signature, as [DNSKey.Verify] gets them. That does
// not depend on the time, the zone or the trust anchors. Everything else that
// decides whether an RRSIG verifies is checked each time: its validity
// window, its signer, and the flags, the key tag and the authentication of
// the key. Zones and verifiers of any kind can therefore share one, and no
// outcome differs from that without it.
//
// A signature that did not verify, or could not be checked, is not
// remembered. Nor is one beyond the first 4,096, which a single zone with many
// signatures can fill, or one of more than 512 octets or by a key of more than
// 1,027, the most that DNSSEC allows. Each of these is checked again each
// time, with the same outcome. Validations that see a signature for the first
// time at the same time each make the computation.
//
// The zero value is empty and ready to use. It is safe for concurrent use,
// and must not be copied after its first use.
type VerifiedSignatures struct {
	mu    sync.Mutex
	names map[signatureName]struct{}
}

// signatureName names a signature with the key and the data it is checked
// with, by a SHA-256 digest of them.
type signatureName [sha256.Size]byte

// NewVerifiedSignatures returns an empty [VerifiedSignatures].
func NewVerifiedSignatures() *VerifiedSignatures { return &VerifiedSignatures{} }

// Len returns the number of signatures remembered.
func (v *VerifiedSignatures) Len() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.names)
}

func (v *VerifiedSignatures) has(name signatureName) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.names[name]
	return ok
}

func (v *VerifiedSignatures) add(name signatureName) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.names) >= maxVerifiedSignatures {
		return
	}
	if v.names == nil {
		v.names = map[signatureName]struct{}{}
	}
	v.names[name] = struct{}{}
}

// verifyWith returns what gives the outcome of [DNSKey.Verify] for signature
// over data under a key, without computing it when v holds that it verifies.
// A nil v holds nothing.
func (v *VerifiedSignatures) verifyWith(data, signature []byte) func(*DNSKey) (bool, error) {
	compute := func(k *DNSKey) (bool, error) { return k.Verify(data, signature) }
	if v == nil || len(signature) > maxRememberedSignatureOctets {
		return compute
	}
	// Once, as any number of keys can have one tag, and only for a key that
	// needs it.
	digest := sync.OnceValue(func() [sha256.Size]byte { return sha256.Sum256(data) })
	return func(k *DNSKey) (bool, error) {
		if len(k.KeyData) > maxRememberedKeyOctets {
			return compute(k)
		}
		name := nameOfSignature(k, digest(), signature)
		if v.has(name) {
			return true, nil
		}
		ok, err := compute(k)
		if ok && err == nil {
			v.add(name)
		}
		return ok, err
	}
}

// nameOfSignature names signature under k over the data with that digest.
// Each part has a fixed size or its length before it, so that no other parts
// give the same octets.
func nameOfSignature(k *DNSKey, digest [sha256.Size]byte, signature []byte) signatureName {
	h := sha256.New()
	h.Write([]byte{k.Algorithm})
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(k.KeyData))))
	h.Write(k.KeyData)
	h.Write(digest[:])
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(signature))))
	h.Write(signature)
	return signatureName(h.Sum(nil))
}
