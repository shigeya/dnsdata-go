package memory_test

import (
	"errors"
	"testing"

	"github.com/shigeya/dnsdata-go/resolver/memory"
	"github.com/shigeya/dnsdata-go/zone"
)

// UF-014: an apex whose last label ends in an escaped dot (`test\.`) is
// not fully qualified.
func TestNew_ApexWithEscapedFinalDot(t *testing.T) {
	if _, err := memory.New(memory.WithZone(`test\.`, &zone.Zone{})); !errors.Is(err, memory.ErrConfig) {
		t.Errorf(`memory.New(apex "test\.") err = %v, want ErrConfig`, err)
	}
}
