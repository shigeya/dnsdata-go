package signer_test

import (
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/types"
)

// UF-014: a key owner or an apex whose last label ends in an escaped
// dot (`example\.`) is not fully qualified.

func TestKeyOwner_EscapedFinalDotIsRelative(t *testing.T) {
	if _, err := signer.GenerateKey(`example\.`, types.AlgoED25519, signer.FlagsZSK); err == nil {
		t.Error(`GenerateKey("example\.") = nil error, want "not fully qualified"`)
	}
	if _, err := signer.GenerateKey(`example\\.`, types.AlgoED25519, signer.FlagsZSK); err != nil {
		t.Errorf(`GenerateKey("example\\.") = %v, want no error`, err)
	}
}

func TestSignZone_ApexWithEscapedFinalDot(t *testing.T) {
	ksk := mustKey(t, "example.test.", "child", signer.FlagsKSK)
	_, err := signer.SignZone(exampleZone(t, ksk), `example.test\.`, []*signer.Key{ksk}, signOpts())
	if err == nil || !strings.Contains(err.Error(), "not fully qualified") {
		t.Errorf(`SignZone(apex "example.test\.") err = %v, want "not fully qualified"`, err)
	}
}
