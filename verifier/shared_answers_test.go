package verifier_test

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

var updateAnswers = flag.Bool("update-answers", false, "regenerate testdata/verifier_answers.json")

// answersFile is testdata/verifier_answers.json: the answers of whole
// resolutions with the outcome each has to have. dnsdata-js and dnsdata-rs
// read the same file.
type answersFile struct {
	Source string        `json:"source"`
	Cases  []answersCase `json:"cases"`
}

type answersCase struct {
	Name    string            `json:"name"`
	Now     int64             `json:"now"` // the clock, in Unix seconds
	Anchors []dnssec.AnchorDS `json:"anchors"`
	QName   string            `json:"qname"`
	QType   string            `json:"qtype"`
	// Responses has the records of each lookup; any other has none.
	Responses []answersResponse `json:"responses"`
	Want      answersWant       `json:"want"`
}

type answersResponse struct {
	Name    string          `json:"name"`
	Type    string          `json:"type"`
	Records []answersRecord `json:"records"`
}

type answersRecord struct {
	Name  string `json:"name"`
	TTL   uint32 `json:"ttl"`
	Class uint16 `json:"class"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// answersWant is the outcome. What is absent is not compared, but for the
// reason code, which is then empty.
type answersWant struct {
	Verdict        string   `json:"verdict"`
	ReasonCode     string   `json:"reasonCode,omitempty"`
	TTLs           []uint32 `json:"ttls,omitempty"`        // of the records of the answer
	NegativeTTL    *uint32  `json:"negativeTtl,omitempty"` // of the SOA of a denial
	NegativeReason string   `json:"negativeReason,omitempty"`
}

// answersToCome are the kinds of cases that the next changes are for.
var answersToCome = []string{"time", "ttl", "nsec", "nsec3", "order", "bitmap"}

var answersPath = filepath.Join("..", "testdata", "verifier_answers.json")

func TestSharedAnswers(t *testing.T) {
	dnssec.RegisterHandlers()
	if *updateAnswers {
		writeAnswers(t, answersPath)
	}
	raw, err := os.ReadFile(answersPath)
	if err != nil {
		t.Fatal(err)
	}
	var file answersFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if kind, _, _ := strings.Cut(c.Name, ":"); slices.Contains(answersToCome, kind) {
				t.Skip("not decided this way yet")
			}
			for _, mode := range []verifier.CutDiscovery{verifier.CutByLabel, verifier.CutBySigner} {
				// The records come out of a zone in no fixed order.
				for i := 0; i < 8 && !t.Failed(); i++ {
					c.check(t, mode)
				}
			}
		})
	}
}

func (c answersCase) check(t *testing.T, mode verifier.CutDiscovery) {
	t.Helper()
	v, err := verifier.NewVerifier(
		verifier.WithResolver(&mockResolver{responses: c.lookups(t)}),
		verifier.WithTrustAnchors(&dnssec.RootAnchors{DS: c.Anchors}),
		verifier.WithClock(func() time.Time { return time.Unix(c.Now, 0) }),
		verifier.WithCutDiscovery(mode),
	)
	if err != nil {
		t.Fatal(err)
	}
	qtype, err := types.StringToRRType(c.QType)
	if err != nil {
		t.Fatal(err)
	}
	res, err := v.Validate(context.Background(), c.QName, qtype)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got := res.Verdict.String(); got != c.Want.Verdict || res.ReasonCode != c.Want.ReasonCode {
		t.Errorf("mode %d: %s %q (%s%s), want %s %q", mode, got, res.ReasonCode, res.BogusReason, res.InsecureReason,
			c.Want.Verdict, c.Want.ReasonCode)
		return
	}
	if c.Want.TTLs != nil {
		var got []uint32
		if res.Answer != nil {
			for _, r := range res.Answer.Records {
				got = append(got, r.TTL)
			}
		}
		if !slices.Equal(got, c.Want.TTLs) {
			t.Errorf("mode %d: TTLs %v, want %v", mode, got, c.Want.TTLs)
		}
	}
	if want := c.Want.NegativeTTL; want != nil && (res.NegativeSOA == nil || res.NegativeSOA.NegativeTTL != *want) {
		t.Errorf("mode %d: NegativeSOA %+v, want a NegativeTTL of %d", mode, res.NegativeSOA, *want)
	}
	if want := c.Want.NegativeReason; want != "" && res.NegativeReason != want {
		t.Errorf("mode %d: NegativeReason %q, want %q", mode, res.NegativeReason, want)
	}
}

func (c answersCase) lookups(t *testing.T) map[lookupKey][]*zone.ResourceRecord {
	t.Helper()
	out := map[lookupKey][]*zone.ResourceRecord{}
	for _, r := range c.Responses {
		qtype, err := types.StringToRRType(r.Type)
		if err != nil {
			t.Fatal(err)
		}
		records := make([]*zone.ResourceRecord, 0, len(r.Records))
		for _, rec := range r.Records {
			rr, err := zone.NewResourceRecord(rec.Name, rec.TTL, rec.Class, rec.Type, rec.Value)
			if err != nil {
				t.Fatal(err)
			}
			records = append(records, rr)
		}
		out[lookupKey{r.Name, qtype}] = records
	}
	return out
}
