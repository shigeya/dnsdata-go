package zone_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/wire"
	"github.com/shigeya/dnsdata-go/zone"
)

// TestReadLargeRecords reads records of the most RDATA there can be, written
// with one octet on each line.
func TestReadLargeRecords(t *testing.T) {
	const (
		typeUnknown = 65400
		records     = 12
		octets      = 65535
		rdLength    = 2
	)
	rdata := strings.Repeat("AB ; an octet\n", octets)
	var text strings.Builder
	for i := range records {
		fmt.Fprintf(&text, "r%d.example. 60 IN TYPE%d \\# %d (\n%s)\n", i, typeUnknown, octets, rdata)
	}
	readers := map[string]func(*zone.Zone, string) error{
		"ReadString":       (*zone.Zone).ReadString,
		"ReadStringStrict": (*zone.Zone).ReadStringStrict,
	}
	for name, read := range readers {
		t.Run(name, func(t *testing.T) {
			var z zone.Zone
			if err := read(&z, text.String()); err != nil {
				t.Fatal(err)
			}
			for i := range records {
				rr := z.FindRR(fmt.Sprintf("r%d.example.", i), typeUnknown)
				if rr == nil {
					t.Fatalf("record %d is missing", i)
				}
				var b wire.Builder
				if err := rr.WireBody(&b); err != nil {
					t.Fatalf("record %d: %v", i, err)
				}
				body := b.Clone()
				if want := strings.Repeat("\xab", octets); len(body) < rdLength || string(body[rdLength:]) != want {
					t.Errorf("record %d encodes to %d octets, not to the %d written", i, len(body)-rdLength, octets)
				}
			}
		})
	}
}
