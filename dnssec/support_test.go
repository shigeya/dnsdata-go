package dnssec_test

import (
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec"
)

func TestSupportsAlgorithm(t *testing.T) {
	for _, c := range []struct {
		algorithm uint8
		want      bool
	}{
		{3, false}, {5, true}, {7, true}, {8, true}, {10, true}, {12, false},
		{13, true}, {14, true}, {15, true}, {16, false}, {253, false},
	} {
		if got := dnssec.SupportsAlgorithm(c.algorithm); got != c.want {
			t.Errorf("SupportsAlgorithm(%d) = %v, want %v", c.algorithm, got, c.want)
		}
	}
}

func TestSupportsDigestType(t *testing.T) {
	for _, c := range []struct {
		digestType uint8
		want       bool
	}{
		{0, false}, {1, true}, {2, true}, {3, false}, {4, true}, {5, false},
	} {
		if got := dnssec.SupportsDigestType(c.digestType); got != c.want {
			t.Errorf("SupportsDigestType(%d) = %v, want %v", c.digestType, got, c.want)
		}
	}
}
