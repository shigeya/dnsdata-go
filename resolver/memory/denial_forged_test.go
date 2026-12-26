package memory_test

import (
	"context"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/zone"
)

// withValues is outcome with the data of a Secure answer.
func withValues(res *verifier.Result) string {
	out := outcome(res)
	if res.Answer != nil {
		for _, rr := range res.Answer.Records {
			out += " " + rr.Value
		}
	}
	return out
}

// childDenials are denial records of child.test. as its answers carry
// them.
func (z denialZones) childDenials(t *testing.T) []*zone.ResourceRecord {
	t.Helper()
	var out []*zone.ResourceRecord
	for _, q := range []string{"child.test.", "www.child.test.", "nope.child.test.", "a.sub.child.test."} {
		resp, err := z.auth.Query(context.Background(), q, types.TypeMX)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, resp.Records...)
	}
	return out
}

// TestDenialProof_WithoutDSAnswers: a DS query answered with nothing, or
// with denial records that do not prove the DS absent, is taken as "no
// zone cut here" and the walk goes on in the parent. Whatever the answer
// then carries, the outcome is that of the authority's own answers or a
// rejection.
func TestDenialProof_WithoutDSAnswers(t *testing.T) {
	questions := []struct {
		qname string
		qtype uint16
	}{
		{"www.test.", types.TypeA}, {"www.test.", types.TypeTXT}, {"nope.test.", types.TypeA},
		{"ent.test.", types.TypeA}, {"x.ent.test.", types.TypeA}, {"deep.test.", types.TypeA},
		{"q.w.test.", types.TypeA}, {"www.w.test.", types.TypeA}, {"a.www.w.test.", types.TypeA},
		{"q.wc.test.", types.TypeA}, {"al.test.", types.TypeA}, {"ad.test.", types.TypeA},
		{"d.test.", types.TypeA}, {"www.d.test.", types.TypeA}, {"nope.d.test.", types.TypeA},
		{"child.test.", types.TypeA}, {"child.test.", types.TypeNS}, {"child.test.", types.TypeMX},
		{"www.child.test.", types.TypeA}, {"www.child.test.", types.TypeMX}, {"nope.child.test.", types.TypeA},
		{"a.sub.child.test.", types.TypeA}, {"s.deep.test.", types.TypeA}, {"www.s.deep.test.", types.TypeA},
		{"nope.s.deep.test.", types.TypeA}, {"u.test.", types.TypeA}, {"a.u.w.test.", types.TypeA},
		{"v.vent.test.", types.TypeA},
	}
	for _, kind := range denialKinds {
		z := buildDenialZones(t, kind.nsec3)
		parent, child := z.denials(), z.childDenials(t)
		both := joined(parent, child)
		for _, q := range questions {
			forged := []*zone.ResourceRecord{{Label: q.qname, TTL: 60, Class: 1, Type: q.qtype, Value: "203.0.113.66"}}
			if q.qtype != types.TypeA {
				forged[0].Value = "forged.test."
			}
			own, err := z.auth.Query(context.Background(), q.qname, q.qtype)
			if err != nil {
				t.Fatal(err)
			}
			wild, wildSigs := z.relabelledN(t, "*.w.test.", types.TypeA, q.qname, 1)
			alias, aliasSigs := z.relabelledN(t, "*.wc.test.", types.TypeCNAME, q.qname, 1)
			answers := map[string][]*zone.ResourceRecord{
				"own":                 own.Records,
				"own, denials":        joined(own.Records, both),
				"denials":             parent,
				"child denials":       child,
				"forged":              forged,
				"forged, denials":     joined(forged, both),
				"wildcard, denials":   joined(wild, wildSigs, both),
				"wildcard CNAME, all": joined(alias, aliasSigs, both),
			}
			for _, m := range containModes {
				want := withValues(z.validate(t, z.auth, m.mode, q.qname, q.qtype))
				for what, records := range answers {
					for ds, dsRecords := range map[string][]*zone.ResourceRecord{"empty": nil, "denials": both} {
						r := scripted{a: z.auth, name: q.qname, qtype: q.qtype, records: records, noDS: true, dsRecords: dsRecords}
						got := withValues(z.validate(t, r, m.mode, q.qname, q.qtype))
						isBothInsecure := strings.HasPrefix(got, "insecure ") && strings.HasPrefix(want, "insecure ")
						if got != want && !isRejected(got) && !isBothInsecure {
							t.Errorf("%s %s %s %s, answer %s, DS %s: %s, want %s or a rejection", kind.name, m.name,
								q.qname, types.RRTypeName(q.qtype), what, ds, got, want)
						}
					}
				}
			}
		}
	}
}
