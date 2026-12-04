package zone_test

// Fixed vectors for DNS key records (testdata/records_01.json): the key
// identifiers of public keys (KI) and key matching against a TLSA RRset
// (MATCH), checked through zone.OPKEY. The NAME, RECNAME and PIN groups
// are checked for shape here; the code that reads them comes later.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/shigeya/dnsdata-go/zone"
)

// records01GroupCounts is the number of vectors per group.
var records01GroupCounts = map[string]int{
	"KI":      5,
	"MATCH":   20,
	"NAME":    7,
	"RECNAME": 12,
	"PIN":     41,
}

// records01OpenQuestions lists the vectors whose expected value rests on
// a point the draft leaves open, with the question each carries.
var records01OpenQuestions = [][2]string{
	{"PIN-25", "name-length"},
}

// records01PINForms are the PIN forms, as the data names them.
var records01PINForms = []string{"issuer", "no-issuer", "unusable", "disregarded"}

type records01Doc struct {
	Keys    map[string]records01Key `json:"keys"`
	Vectors []records01Vector       `json:"vectors"`
}

type records01Key struct {
	SPKIDER       string            `json:"spki_der"`
	KeyIdentifier map[string]string `json:"key_identifier"`
}

type records01Vector struct {
	ID       string          `json:"id"`
	Group    string          `json:"group"`
	Input    json.RawMessage `json:"input"`
	Expected json.RawMessage `json:"expected"`
	Open     *struct {
		Question string `json:"question"`
	} `json:"open"`
}

func loadRecords01(t *testing.T) records01Doc {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "records_01.json"))
	if err != nil {
		t.Fatalf("read records_01.json: %v", err)
	}
	var d records01Doc
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("parse records_01.json: %v", err)
	}
	return d
}

func records01Group(d records01Doc, name string) []records01Vector {
	var out []records01Vector
	for _, v := range d.Vectors {
		if v.Group == name {
			out = append(out, v)
		}
	}
	return out
}

func records01Hex(t *testing.T, id, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("%s: bad hex %q: %v", id, s, err)
	}
	return b
}

func TestRecords01GroupsAndOpenMarkers(t *testing.T) {
	d := loadRecords01(t)
	counts := map[string]int{}
	var open [][2]string
	for _, v := range d.Vectors {
		counts[v.Group]++
		if v.Open != nil {
			open = append(open, [2]string{v.ID, v.Open.Question})
		}
	}
	if !reflect.DeepEqual(counts, records01GroupCounts) {
		t.Errorf("group counts = %v, want %v", counts, records01GroupCounts)
	}
	if !reflect.DeepEqual(open, records01OpenQuestions) {
		t.Errorf("open markers = %v, want %v", open, records01OpenQuestions)
	}
}

func TestRecords01PINFormsAreKnown(t *testing.T) {
	d := loadRecords01(t)
	for _, v := range records01Group(d, "PIN") {
		var exp struct {
			Forms []struct {
				Form string `json:"form"`
			} `json:"forms"`
		}
		if err := json.Unmarshal(v.Expected, &exp); err != nil {
			t.Fatalf("%s: expected: %v", v.ID, err)
		}
		if len(exp.Forms) == 0 {
			t.Errorf("%s: no forms", v.ID)
		}
		for _, f := range exp.Forms {
			if !slices.Contains(records01PINForms, f.Form) {
				t.Errorf("%s: unknown form %q", v.ID, f.Form)
			}
		}
	}
}

// KI: the key identifiers are the SHA-256 (1) and SHA-512 (2) digests of
// the DER SubjectPublicKeyInfo, as OPKEY matching types 1 and 2 carry
// them.
func TestRecords01KeyIdentifiers(t *testing.T) {
	d := loadRecords01(t)
	for _, v := range records01Group(d, "KI") {
		var in struct {
			Key string `json:"key"`
		}
		var exp struct {
			SPKIDER       string            `json:"spki_der"`
			KeyIdentifier map[string]string `json:"key_identifier"`
		}
		if err := json.Unmarshal(v.Input, &in); err != nil {
			t.Fatalf("%s: input: %v", v.ID, err)
		}
		if err := json.Unmarshal(v.Expected, &exp); err != nil {
			t.Fatalf("%s: expected: %v", v.ID, err)
		}
		key, ok := d.Keys[in.Key]
		if !ok {
			t.Fatalf("%s: no key %q", v.ID, in.Key)
		}
		if exp.SPKIDER != key.SPKIDER {
			t.Errorf("%s: spki_der differs from keys[%s]", v.ID, in.Key)
		}
		if !reflect.DeepEqual(exp.KeyIdentifier, key.KeyIdentifier) {
			t.Errorf("%s: key_identifier differs from keys[%s]", v.ID, in.Key)
		}
		spki := records01Hex(t, v.ID, key.SPKIDER)
		for mtText, want := range key.KeyIdentifier {
			mt, err := strconv.ParseUint(mtText, 10, 8)
			if err != nil {
				t.Fatalf("%s: matching type %q: %v", v.ID, mtText, err)
			}
			k, err := zone.NewOPKEYForSPKI(uint8(mt), spki)
			if err != nil {
				t.Fatalf("%s mt %d: %v", v.ID, mt, err)
			}
			if got := hex.EncodeToString(k.CertificateAssociationData); got != want {
				t.Errorf("%s mt %d: got %s, want %s", v.ID, mt, got, want)
			}
		}
	}
}

// MATCH: whether a key is valid against a TLSA RRset read as OPKEY RDATA.
func TestRecords01KeyMatching(t *testing.T) {
	d := loadRecords01(t)
	for _, v := range records01Group(d, "MATCH") {
		var in struct {
			Key   string `json:"key"`
			RRset []struct {
				Usage    uint8  `json:"usage"`
				Selector uint8  `json:"selector"`
				MT       uint8  `json:"mt"`
				Data     string `json:"data"`
			} `json:"rrset"`
			VerifierMatchingTypes []uint8 `json:"verifier_matching_types"`
		}
		var exp struct {
			Current bool `json:"current"`
		}
		if err := json.Unmarshal(v.Input, &in); err != nil {
			t.Fatalf("%s: input: %v", v.ID, err)
		}
		if err := json.Unmarshal(v.Expected, &exp); err != nil {
			t.Fatalf("%s: expected: %v", v.ID, err)
		}
		key, ok := d.Keys[in.Key]
		if !ok {
			t.Fatalf("%s: no key %q", v.ID, in.Key)
		}
		rrset := make([]zone.OPKEY, 0, len(in.RRset))
		for _, rr := range in.RRset {
			rrset = append(rrset, zone.OPKEY{
				Usage:                      rr.Usage,
				Selector:                   rr.Selector,
				MatchingType:               rr.MT,
				CertificateAssociationData: records01Hex(t, v.ID, rr.Data),
			})
		}
		got, err := zone.MatchOPKEYSPKI(records01Hex(t, v.ID, key.SPKIDER), rrset, in.VerifierMatchingTypes...)
		if err != nil {
			t.Errorf("%s: %v", v.ID, err)
			continue
		}
		if got != exp.Current {
			t.Errorf("%s: current = %v, want %v", v.ID, got, exp.Current)
		}
	}
}
