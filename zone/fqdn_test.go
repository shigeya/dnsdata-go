package zone_test

import (
	"errors"
	"testing"

	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/zone"
)

// UF-014: a name whose last label ends in an escaped dot (`a\.`) is
// relative, in $ORIGIN and in owner names, in both zone readers.

func TestReadStringStrict_OriginWithEscapedFinalDot(t *testing.T) {
	var z zone.Zone
	err := z.ReadStringStrict("$ORIGIN example\\.\n$TTL 60\nx A 192.0.2.1\n")
	if !errors.Is(err, zone.ErrPresentationFormat) {
		t.Errorf("err = %v, want ErrPresentationFormat ($ORIGIN is not absolute)", err)
	}
	var ok zone.Zone
	if err := ok.ReadStringStrict("$ORIGIN example\\\\.\n$TTL 60\nx A 192.0.2.1\n"); err != nil {
		t.Errorf(`$ORIGIN example\\.: %v`, err)
	}
	if ok.FindRR(`x.example\\.`, types.TypeA) == nil {
		t.Errorf(`x.example\\. A not found`)
	}
}

func TestReadString_OwnerWithEscapedFinalDotIsRelative(t *testing.T) {
	var z zone.Zone
	_ = z.ReadString("$ORIGIN example.com.\nwww.a\\. 3600 IN A 192.0.2.1\n")
	if z.FindRR(`www.a\..example.com.`, types.TypeA) == nil {
		t.Errorf(`www.a\. was not qualified with the origin`)
	}
}
