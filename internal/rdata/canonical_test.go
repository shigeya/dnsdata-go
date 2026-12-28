package rdata

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCanonical(t *testing.T) {
	text, err := os.ReadFile(filepath.Join("..", "..", "testdata", "canonical_rdata.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct {
			Name             string
			Type             uint16
			RData, Canonical string
		}
	}
	if err := json.Unmarshal(text, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) != 34 {
		t.Fatalf("%d vectors, want 34", len(doc.Vectors))
	}
	for _, v := range doc.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			in, err := hex.DecodeString(v.RData)
			if err != nil {
				t.Fatal(err)
			}
			given := bytes.Clone(in)
			if got := hex.EncodeToString(Canonical(v.Type, in)); got != v.Canonical {
				t.Errorf("Canonical = %s, want %s", got, v.Canonical)
			}
			if !bytes.Equal(in, given) {
				t.Error("Canonical wrote to its argument")
			}
		})
	}
}
