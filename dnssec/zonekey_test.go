package dnssec_test

import (
	"strings"
	"testing"
	"time"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
)

// TestCheckRRSIG_KeyIsNotAZoneKey: a DNSKEY without the Zone Key flag, with
// a protocol other than 3, or with the REVOKE flag verifies no RRSIG in any
// mode, even when it is trusted and its signature is good (RFC 4034 §2.1.1,
// §2.1.2, RFC 5011 §2.1).
func TestCheckRRSIG_KeyIsNotAZoneKey(t *testing.T) {
	const apex, www = "zonekey.example.", "www.zonekey.example."
	modes := []dnssec.KeyVerifyMode{dnssec.KeyModeNone, dnssec.KeyModeKSK, dnssec.KeyModeZSK, dnssec.KeyModeCSK}

	for _, c := range []struct {
		name, protocol string
		flags          uint16
		want           dnssec.SigStatus
	}{
		{"KSK", "3", 257, dnssec.SigVerified},
		{"ZSK", "3", 256, dnssec.SigVerified},
		{"other flags beside zone key", "3", 0x7f01, dnssec.SigVerified},
		{"no flag", "3", 0, dnssec.SigNoMatchingKey},
		{"SEP without zone key", "3", 1, dnssec.SigNoMatchingKey},
		{"protocol 2", "2", 257, dnssec.SigNoMatchingKey},
		{"protocol 0", "0", 256, dnssec.SigNoMatchingKey},
		{"revoked KSK", "3", 0x0181, dnssec.SigNoMatchingKey},
		{"revoked ZSK", "3", 0x0180, dnssec.SigNoMatchingKey},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &kskFixture{
				z:         dnssec.NewZone(),
				apex:      apex,
				inception: time.Now().Add(-1 * time.Hour).Unix(),
				expire:    time.Now().Add(24 * time.Hour).Unix(),
			}
			priv, value := genECDSAKey(t, c.flags)
			fields := strings.Fields(value)
			fields[1] = c.protocol
			key := f.addKey(t, joinSpace(fields...))
			key.SetPrivateKey(priv)
			f.z.AddTrustedKey(key)
			if _, err := f.z.AddRRFromParts(www, 300, "IN", "A", "192.0.2.60"); err != nil {
				t.Fatal(err)
			}
			f.sign(t, apex, types.TypeDNSKEY, key)
			f.sign(t, www, types.TypeA, key)

			for _, mode := range modes {
				if got := statuses(f.z, www, types.TypeA, mode)[key.KeyTag]; got != c.want {
					t.Errorf("mode %d: %s, want %s", mode, got, c.want)
				}
			}
			if got := statuses(f.z, apex, types.TypeDNSKEY, dnssec.KeyModeKSK)[key.KeyTag]; got != c.want {
				t.Errorf("DNSKEY rrset: %s, want %s", got, c.want)
			}
		})
	}
}
