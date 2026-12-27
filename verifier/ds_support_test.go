package verifier_test

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

// UF-017: a delegation whose authenticated DS RRset holds no DS the
// library can use (unknown or unimplemented algorithm, or unknown digest
// type) has no supported authentication path, and is treated as if the
// parent had proven that no DS exists: Insecure (RFC 4035 §5.2,
// RFC 6840 §5.2). One usable DS keeps the delegation signed, and a usable
// DS that matches no key is still Bogus.

const (
	unknownDSAlgorithm  = 253 // PRIVATEDNS: no key of it can be verified
	ed448Algorithm      = 16  // registered, not implemented here
	unknownDigestType   = 3   // GOST R 34.11-94: registered, not implemented here
	digestTypeSHA256    = 2
	ed448PublicKeySize  = 57
	ed448SignatureBytes = 114
)

// dsValue renders a DS for key with its algorithm field and digest type
// chosen by the caller; the digest is SHA-256 over the key either way.
func dsValue(t *testing.T, key *dnssec.DNSKey, algorithm, digestType uint8) string {
	t.Helper()
	data, err := key.DSDigestData()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return joinSpace(decUint(key.KeyTag), decUint(algorithm), decUint(digestType), hex.EncodeToString(sum[:]))
}

// dsSHA1 renders the SHA-1 DS for key.
func dsSHA1(t *testing.T, key *dnssec.DNSKey) string {
	t.Helper()
	data, err := key.DSDigestData()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum(data)
	return joinSpace(decUint(key.KeyTag), decUint(key.Algorithm), "1", hex.EncodeToString(sum[:]))
}

// addEd448Key adds a KSK of the unimplemented Ed448 algorithm to the
// DNSKEY rrset of child, with an RRSIG over that rrset under it (random
// bytes: it cannot be checked), and returns the key.
func addEd448Key(t *testing.T, child *signedZone, f *reasonFixture) *dnssec.DNSKey {
	t.Helper()
	keyData := randomBytes(t, ed448PublicKeySize)
	rr, err := child.z.AddRRFromParts(child.name, 3600, "IN", "DNSKEY",
		"257 3 16 "+base64.StdEncoding.EncodeToString(keyData))
	if err != nil {
		t.Fatal(err)
	}
	key := rr.Handler().(*dnssec.DNSKey)
	rrsig, err := zone.NewResourceRecord(child.name, 3600, "IN", "RRSIG", joinSpace(
		"DNSKEY 16 2 3600", decUint(uint32(f.expire)), decUint(uint32(f.inception)), decUint(key.KeyTag),
		child.name, base64.StdEncoding.EncodeToString(randomBytes(t, ed448SignatureBytes))))
	if err != nil {
		t.Fatal(err)
	}
	child.z.AddRR(rrsig)
	return key
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

type dsSupportCase struct {
	name string
	// ds returns the DS values com. publishes for other.com., whose
	// DNSKEY rrset is child's.
	ds      func(t *testing.T, f *reasonFixture, child *signedZone) []string
	verdict verifier.Verdict
	code    string
}

var dsSupportCases = []dsSupportCase{
	{"unknown algorithm only", func(t *testing.T, _ *reasonFixture, c *signedZone) []string {
		return []string{dsValue(t, c.key, unknownDSAlgorithm, digestTypeSHA256)}
	}, verifier.VerdictInsecure, verifier.CodeDSUnsupported},

	{"unknown digest type only", func(t *testing.T, _ *reasonFixture, c *signedZone) []string {
		return []string{dsValue(t, c.key, c.key.Algorithm, unknownDigestType)}
	}, verifier.VerdictInsecure, verifier.CodeDSUnsupported},

	{"unknown algorithm and unknown digest type", func(t *testing.T, _ *reasonFixture, c *signedZone) []string {
		return []string{
			dsValue(t, c.key, unknownDSAlgorithm, digestTypeSHA256),
			dsValue(t, c.key, c.key.Algorithm, unknownDigestType),
		}
	}, verifier.VerdictInsecure, verifier.CodeDSUnsupported},

	// The DS matches a key, but the key's algorithm cannot be verified.
	{"unimplemented key algorithm only", func(t *testing.T, f *reasonFixture, c *signedZone) []string {
		ed448 := addEd448Key(t, c, f)
		return []string{dsValue(t, ed448, ed448Algorithm, digestTypeSHA256)}
	}, verifier.VerdictInsecure, verifier.CodeDSUnsupported},

	{"usable DS beside an unknown one", func(t *testing.T, _ *reasonFixture, c *signedZone) []string {
		return []string{
			dsValue(t, c.key, unknownDSAlgorithm, digestTypeSHA256),
			dsValue(t, c.key, c.key.Algorithm, digestTypeSHA256),
		}
	}, verifier.VerdictSecure, ""},

	// The unknown digest type comes first and names the same key.
	{"usable DS after one of an unknown digest type", func(t *testing.T, _ *reasonFixture, c *signedZone) []string {
		return []string{
			dsValue(t, c.key, c.key.Algorithm, unknownDigestType),
			dsValue(t, c.key, c.key.Algorithm, digestTypeSHA256),
		}
	}, verifier.VerdictSecure, ""},

	{"SHA-1 only", func(t *testing.T, _ *reasonFixture, c *signedZone) []string {
		return []string{dsSHA1(t, c.key)}
	}, verifier.VerdictSecure, ""},

	{"SHA-1 and SHA-256", func(t *testing.T, _ *reasonFixture, c *signedZone) []string {
		return []string{dsSHA1(t, c.key), dsValue(t, c.key, c.key.Algorithm, digestTypeSHA256)}
	}, verifier.VerdictSecure, ""},

	// RFC 4509 §3: the SHA-1 one is ignored where a SHA-256 one is there.
	{"SHA-1 beside a SHA-256 matching no key", func(t *testing.T, f *reasonFixture, c *signedZone) []string {
		other := newSignedZone(t, "other.com.", f.inception, f.expire)
		return []string{dsSHA1(t, c.key), dsValue(t, other.key, other.key.Algorithm, digestTypeSHA256)}
	}, verifier.VerdictBogus, verifier.CodeDSMismatch},

	// A SHA-256 one that cannot be used does not take the SHA-1 one away.
	{"SHA-1 beside a SHA-256 of an unknown algorithm", func(t *testing.T, _ *reasonFixture, c *signedZone) []string {
		return []string{dsValue(t, c.key, unknownDSAlgorithm, digestTypeSHA256), dsSHA1(t, c.key)}
	}, verifier.VerdictSecure, ""},

	{"usable DS matching no key beside an unknown one", func(t *testing.T, f *reasonFixture, c *signedZone) []string {
		other := newSignedZone(t, "other.com.", f.inception, f.expire)
		return []string{
			dsValue(t, c.key, unknownDSAlgorithm, digestTypeSHA256),
			dsValue(t, other.key, other.key.Algorithm, digestTypeSHA256),
		}
	}, verifier.VerdictBogus, verifier.CodeDSMismatch},
}

func TestValidate_DSWithoutSupportedAlgorithm(t *testing.T) {
	for _, c := range dsSupportCases {
		t.Run(c.name, func(t *testing.T) {
			f := newReasonFixture(t)
			child := newSignedZone(t, "other.com.", f.inception, f.expire)
			for _, ds := range c.ds(t, f, child) {
				f.com.addSignedRR(t, "other.com.", 3600, types.TypeDS, ds, f.inception, f.expire)
			}
			child.addSignedRR(t, "www.other.com.", 300, types.TypeA, "192.0.2.20", f.inception, f.expire)
			f.resp[lookupKey{"other.com.", types.TypeDS}] = rrsetWithSigs(f.com.z, "other.com.", types.TypeDS)
			f.resp[lookupKey{"other.com.", types.TypeDNSKEY}] = rrsetWithSigs(child.z, "other.com.", types.TypeDNSKEY)
			f.resp[lookupKey{"www.other.com.", types.TypeA}] = rrsetWithSigs(child.z, "www.other.com.", types.TypeA)

			res, err := f.validate(t, "www.other.com.")
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if res.Verdict != c.verdict || res.ReasonCode != c.code {
				t.Fatalf("verdict %s code %q, want %s %q (bogus %q, insecure %q)",
					res.Verdict, res.ReasonCode, c.verdict, c.code, res.BogusReason, res.InsecureReason)
			}
			if c.verdict != verifier.VerdictInsecure {
				return
			}
			if res.InsecureAt != "other.com." || res.InsecureReason == "" {
				t.Errorf("insecure at %q reason %q, want other.com. and a reason", res.InsecureAt, res.InsecureReason)
			}
			if !errors.Is(res.Err(), verifier.ErrNoDS) {
				t.Errorf("Err() = %v, want it to wrap ErrNoDS", res.Err())
			}
		})
	}
}
