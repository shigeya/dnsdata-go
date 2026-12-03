package types_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/types"
)

// The OPKEY RR type was withdrawn (draft-shigeya-dns-opkey-01 publishes
// OPKEY RDATA only as TLSA), so the library knows no OPKEY type: the
// mnemonic is an unknown type like any other, and type 0 stays INVALID
// and is not a valid qtype. The TLSA form stays in zone (UP-021).

func TestStringToRRType_OPKEYIsUnknown(t *testing.T) {
	got, err := types.StringToRRType("OPKEY")
	if !errors.Is(err, types.ErrUnknownRRType) {
		t.Fatalf("StringToRRType(OPKEY) = %d, %v; want ErrUnknownRRType", got, err)
	}
	if strings.Contains(err.Error(), "allocated") {
		t.Errorf("error %q still speaks of an allocation", err)
	}
}

func TestOPKEYWithdrawn_TypeZeroUnchanged(t *testing.T) {
	name, err := types.RRTypeToString(0)
	if err != nil || name != "INVALID" {
		t.Errorf("RRTypeToString(0) = %q, %v; want INVALID", name, err)
	}
	if types.QTypeValidForRequest(0) {
		t.Error("QTypeValidForRequest(0) = true, want false")
	}
}
