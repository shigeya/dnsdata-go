package wire_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/shigeya/dnsdata-go/wire"
)

// rdataBoundsVector is one entry of testdata/rdata_bounds.json, shared
// with dnsdata-js and dnsdata-rs. UPSTREAM_FEEDBACK.md UF-009.
type rdataBoundsVector struct {
	Name         string `json:"name"`
	Type         uint16 `json:"type"`
	Message      string `json:"message"`
	RData        string `json:"rdata"`
	RDataStart   int    `json:"rdata_start"`
	Presentation string `json:"presentation"`
	Error        bool   `json:"error"`
}

// TestRDataToString_Bounds: a name that runs past its RDATA, and RDATA
// that does not lie within the message, are RDATA errors, never a panic.
func TestRDataToString_Bounds(t *testing.T) {
	raw, err := os.ReadFile("../testdata/rdata_bounds.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []rdataBoundsVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			msg := mustHex(t, v.Message)
			rdata := mustHex(t, v.RData)
			got, err := rdataToStringNoPanic(t, msg, v.Type, rdata, v.RDataStart)
			if v.Error {
				if !errors.Is(err, wire.ErrRData) {
					t.Errorf("got %q, %v; want ErrRData", got, err)
				}
				return
			}
			if err != nil || got != v.Presentation {
				t.Errorf("got %q, %v; want %q", got, err, v.Presentation)
			}
		})
	}
}

func rdataToStringNoPanic(t *testing.T, msg []byte, rrtype uint16, rdata []byte, start int) (s string, err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("panic: %v", r)
		}
	}()
	return wire.RDataToString(msg, rrtype, rdata, start)
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}
