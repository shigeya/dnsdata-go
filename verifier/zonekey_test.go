package verifier_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
)

// A DNSKEY signs zone data only when its Zone Key flag is set, its protocol
// is 3 (RFC 4034 §2.1.1, §2.1.2; RFC 4035 §5.3.1), and its REVOKE flag is
// not set (RFC 5011 §2.1).

// notZoneKeys are DNSKEY forms that must not verify any RRSIG.
var notZoneKeys = map[string]keyForm{
	"no flag":              {0, 3},
	"SEP without zone key": {1, 3},
	"protocol 2":           {257, 2},
	"protocol 0":           {256, 0},
	"revoked KSK":          {0x0181, 3},
	"revoked ZSK":          {0x0180, 3},
}

// zoneKeyChain is root → com. → example.com. with www.example.com./A,
// where the only key of the root and of example.com. has the given form.
func zoneKeyChain(t *testing.T, root, leaf keyForm) *keyAuthChain {
	t.Helper()
	inception := time.Now().Add(-1 * time.Hour).Unix()
	expire := time.Now().Add(24 * time.Hour).Unix()
	c := &keyAuthChain{
		root:      newSignedZoneWithKey(t, ".", root, inception, expire),
		com:       newSignedZone(t, "com.", inception, expire),
		leaf:      newSignedZoneWithKey(t, "example.com.", leaf, inception, expire),
		inception: inception,
		expire:    expire,
	}
	addAndSignDS(t, c.root, "com.", c.com.key, inception, expire)
	addAndSignDS(t, c.com, "example.com.", c.leaf.key, inception, expire)
	c.leaf.addSignedRR(t, "www.example.com.", 300, types.TypeA, "192.0.2.10", inception, expire)
	return c
}

// TestValidate_KeyIsNotAZoneKey: a key that the DS or the trust anchor
// matches, and whose signature is good, still authenticates nothing.
func TestValidate_KeyIsNotAZoneKey(t *testing.T) {
	good := keyForm{257, 3}
	for name, form := range notZoneKeys {
		t.Run(name, func(t *testing.T) {
			for at, c := range map[string]*keyAuthChain{
				".":            zoneKeyChain(t, form, good),
				"example.com.": zoneKeyChain(t, good, form),
			} {
				res := c.validate(t, c.responses(), "www.example.com.")
				wantBogus(t, res, at)
				if res.ReasonCode != verifier.CodeNoMatchingKey {
					t.Errorf("at %s: ReasonCode = %q, want %q", at, res.ReasonCode, verifier.CodeNoMatchingKey)
				}
			}
		})
	}
}

// TestValidate_SecondKeyIsNotAZoneKey: in a DNSKEY rrset signed by the
// zone's KSK, a key that is not a zone key signs no data, and does not
// disturb the data the other key signs.
func TestValidate_SecondKeyIsNotAZoneKey(t *testing.T) {
	const other = "evil.example.com." // the second name responses serves
	for name, form := range notZoneKeys {
		t.Run(name, func(t *testing.T) {
			c := secondKeyChain(t, form, other)
			wantSecure(t, c.validate(t, c.responses(), "www.example.com."))
			res := c.validate(t, c.responses(), other)
			wantBogus(t, res, "example.com.")
			if res.ReasonCode != verifier.CodeNoMatchingKey {
				t.Errorf("ReasonCode = %q, want %q", res.ReasonCode, verifier.CodeNoMatchingKey)
			}
		})
	}
	t.Run("a zone key", func(t *testing.T) {
		c := secondKeyChain(t, keyForm{256, 3}, other)
		wantSecure(t, c.validate(t, c.responses(), other))
	})
}

// TestValidate_RevokedKeySignsTheKeys: a zone that revokes a key signs its
// DNSKEY rrset with that key as well (RFC 5011 §2.1). The signature by the
// other one is enough.
func TestValidate_RevokedKeySignsTheKeys(t *testing.T) {
	const apex = "example.com."
	c := secondKeyChain(t, keyForm{0x0181, 3}, "evil.example.com.")
	for _, rr := range c.leaf.z.FindRRSet(apex, types.TypeDNSKEY) {
		k := rr.Handler().(*dnssec.DNSKey)
		if k.Flags != 0x0181 {
			continue
		}
		sig, err := c.leaf.z.SignRR(apex, 3600, types.TypeDNSKEY, k, c.inception, c.expire)
		if err != nil {
			t.Fatal(err)
		}
		c.leaf.z.AddRR(sig)
	}
	if n := len(c.leaf.z.FindRRSIGs(apex, types.TypeDNSKEY, "")); n < 2 {
		t.Fatalf("%d RRSIGs over the DNSKEY rrset, want one by each key", n)
	}
	wantSecure(t, c.validate(t, c.responses(), "www.example.com."))
}

// secondKeyChain is the chain of newKeyAuthChain with a second key of the
// given form in example.com., which alone signs owner's A record. The
// DNSKEY rrset is signed by the first key.
func secondKeyChain(t *testing.T, form keyForm, owner string) *keyAuthChain {
	t.Helper()
	c := newKeyAuthChain(t, 257, 257)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	value := joinSpace(decUint(form.flags), decUint(form.protocol), "13",
		base64.StdEncoding.EncodeToString(encodeECDSAP256Coords(t, &priv.PublicKey)))
	rr, err := c.leaf.z.AddRRFromParts("example.com.", 3600, "IN", "DNSKEY", value)
	if err != nil {
		t.Fatal(err)
	}
	second := rr.Handler().(*dnssec.DNSKey)
	second.SetPrivateKey(priv)
	if _, err := c.leaf.z.AddRRFromParts(owner, 300, "IN", "A", "192.0.2.20"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		name  string
		qtype uint16
		key   *dnssec.DNSKey
	}{
		{"example.com.", types.TypeDNSKEY, c.leaf.key},
		{owner, types.TypeA, second},
	} {
		sig, err := c.leaf.z.SignRR(s.name, 300, s.qtype, s.key, c.inception, c.expire)
		if err != nil || sig == nil {
			t.Fatalf("SignRR(%s): %v", s.name, err)
		}
		c.leaf.z.AddRR(sig)
	}
	return c
}
