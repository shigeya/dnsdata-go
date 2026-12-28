package memory_test

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/resolver"
	"github.com/shigeya/dnsdata-go/resolver/memory"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/dnsdata-go/wire"
	"github.com/shigeya/dnsdata-go/zone"
)

// Every field of an Answer that says something about the data must be
// what the signatures covered, whatever text a resolver hands the record
// over in: the value, the TTL, the class, the owner name and how many
// records there are.

const signedAnswerZone = `$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 4294967295
@ NS ns.test.
ns A 192.0.2.1
a A 192.0.2.10
a A 192.0.2.11
aaaa AAAA 2001:db8::1
mapped AAAA ::ffff:192.0.2.1
mx MX 65535 mail.test.
srv SRV 1 65535 443 www.test.
txt TXT "one word" "two"
spf TXT v=spf1
caa CAA 255 issue "ca.test"
ptr PTR www.test.
tlsa TLSA 3 1 1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
sshfp SSHFP 4 2 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
hinfo HINFO "cpu" "os"
naptr NAPTR 100 65535 "u" "E2U+sip" "!^.*$!sip:a@test!" .
uri URI 10 65535 "https://www.test/"
rp RP admin.test. txt.test.
loc LOC 35 0 0.000 N 139 0 0.000 E 10m 1m 10m 10m
svcb SVCB 1 www.test. alpn=h2 port=65535
https HTTPS 1 . alpn=h2
cert CERT 1 65535 8 AAEC
openpgpkey OPENPGPKEY AAEC
al CNAME a.test.
dn DNAME test.
`

func buildSignedAnswers(t *testing.T) wildcardProof {
	t.Helper()
	opts := signer.Options{Inception: inception, Expiration: expiration}
	rootK := fixedKey(t, ".", "root-ksk", signer.FlagsKSK)
	tldK := fixedKey(t, "test.", "test-ksk", signer.FlagsKSK)
	root := readZone(t, `. 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS `+ds(t, tldK)+"\n")
	tld := signWith(t, readZone(t, signedAnswerZone), "test.", []*signer.Key{tldK}, opts)
	a, err := memory.New(
		memory.WithZone(".", signWith(t, root, ".", []*signer.Key{rootK}, opts)),
		memory.WithZone("test.", tld),
	)
	if err != nil {
		t.Fatal(err)
	}
	return wildcardProof{auth: a, tld: tld, rootKSK: rootK}
}

// rewordings are other texts for value: with extra text after it, and with
// numbers that a field cannot hold. A record sent with one of them can
// still encode to the RDATA that was signed.
func rewordings(value string) []string {
	var out []string
	for _, tail := range []string{
		" 203.0.113.66", " 10 evil.test.", "\tx", "\nx", " ; x", "\u00a0x", ` "x"`, " evil=1", " 00", `\032x`, "\x00x", "x",
	} {
		out = append(out, value+tail)
	}
	for _, most := range []string{"255", "65535", "4294967295"} {
		if strings.Contains(value, most) {
			out = append(out, strings.Replace(value, most, "99999999999", 1),
				strings.Replace(value, most, "18446744073709551616", 1))
		}
	}
	return append(out, " "+value, "0"+value, "+"+value, "x "+value)
}

// answerText is the outcome with every record of the answer.
func answerText(res *verifier.Result) string {
	out := []string{}
	if res.Answer != nil {
		for _, rr := range res.Answer.Records {
			out = append(out, fmt.Sprintf("%s %d %d %d %s %x", rr.Name, rr.TTL, rr.Class, rr.Type, rr.Value, rr.RData))
		}
	}
	slices.Sort(out)
	return strings.TrimSpace(outcome(res) + "\n" + strings.Join(out, "\n"))
}

// signedQuestions are the RRsets of the zone.
func signedQuestions(w wildcardProof) []question {
	var out []question
	for _, rr := range w.tld.AllRecords() {
		q := question{rr.Label, rr.Type}
		if rr.Type != types.TypeRRSIG && !slices.Contains(out, q) {
			out = append(out, q)
		}
	}
	return out
}

// TestSignedAnswer_Rewordings: a record whose text says more than the
// RDATA its signature covers is answered as that RDATA, or not at all;
// sent next to the record itself it is not a further record.
func TestSignedAnswer_Rewordings(t *testing.T) {
	w := buildSignedAnswers(t)
	reworded := func(rr *zone.ResourceRecord, i int) *zone.ResourceRecord {
		words := rewordings(rr.Value)
		return record(t, rr.Label, rr.Type, words[i%len(words)])
	}
	for _, q := range signedQuestions(w) {
		for _, m := range containModes {
			want := answerText(w.validate(t, w.auth, m.mode, q.name, q.qtype))
			for i := range rewordings("255 65535 4294967295") {
				for what, e := range map[string]func([]*zone.ResourceRecord, int) []*zone.ResourceRecord{
					"instead": func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
						for j, rr := range records {
							if rr.Type != types.TypeRRSIG {
								records[j] = reworded(rr, i)
							}
						}
						return records
					},
					"next to it": func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
						for _, rr := range ofType(records, q.qtype) {
							records = append(records, reworded(rr, i))
						}
						return records
					},
				} {
					v := w.verifier(t, edited{w.auth, edits{q: e}, map[question]int{}}, m.mode)
					res, err := v.Validate(context.Background(), q.name, q.qtype)
					if err != nil {
						continue // a value that does not parse
					}
					if got := answerText(res); got != want && !isRejected(got) {
						t.Errorf("%s %s %s, rewording %d %s: %q, want %q or a rejected outcome",
							m.name, q.name, types.RRTypeName(q.qtype), i, what, got, want)
					}
				}
			}
		}
	}
}

// TestSignedAnswer_Text: the value of an answer is the text a record read
// off the wire has, in the letter case received.
func TestSignedAnswer_Text(t *testing.T) {
	w := buildSignedAnswers(t)
	for _, tc := range []struct {
		name           string
		rrtype         uint16
		received, want string
	}{
		{"mx.test.", types.TypeMX, "65535 Mail.Test.", "65535 Mail.Test."},
		{"mx.test.", types.TypeMX, "65535   mail.test.  x", "65535 mail.test."},
		{"txt.test.", types.TypeTXT, `"one word" two`, `"one word" "two"`},
		{"spf.test.", types.TypeTXT, "v=spf1", `"v=spf1"`},
		{"sshfp.test.", types.TypeSSHFP, "4 2 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
			`\# 34 040200112233445566778899aabbccddeeff00112233445566778899aabbccddeeff`},
	} {
		q := question{tc.name, tc.rrtype}
		e := edits{q: func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
			return append(ofType(records, types.TypeRRSIG), record(t, tc.name, tc.rrtype, tc.received))
		}}
		res := w.validate(t, edited{w.auth, e, map[question]int{}}, verifier.CutByLabel, tc.name, tc.rrtype)
		if res.Answer == nil {
			t.Errorf("%s: %s, no answer", tc.name, outcome(res))
		} else if got := res.Answer.Records[0].Value; got != tc.want {
			t.Errorf("%s: value %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestSignedAnswer_NamesInOctets: a signature covers the names in the RDATA
// of an RP in lowercase (RFC 4034 §6.2), also when the record is held as the
// octets received, and those are what the answer has, once.
func TestSignedAnswer_NamesInOctets(t *testing.T) {
	w := buildSignedAnswers(t)
	q := question{"rp.test.", types.TypeRP}
	signed := w.validate(t, w.auth, verifier.CutByLabel, q.name, q.qtype).Answer.Records[0].RData
	upper := bytes.ToUpper(signed)
	generic, err := zone.NewResourceRecordFromRData(q.name, 3600, types.ClassIN, q.qtype, upper)
	if err != nil {
		t.Fatal(err)
	}
	received, err := zone.NewResourceRecordWithRData(q.name, 3600, types.ClassIN, q.qtype, wire.FormatGenericRData(upper), upper)
	if err != nil {
		t.Fatal(err)
	}
	for _, rr := range []*zone.ResourceRecord{generic, received} {
		for what, e := range map[string]func([]*zone.ResourceRecord, int) []*zone.ResourceRecord{
			"instead": func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
				return append(ofType(records, types.TypeRRSIG), rr)
			},
			"next to it": func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
				return append(records, rr)
			},
		} {
			res := w.validate(t, edited{w.auth, edits{q: e}, map[question]int{}}, verifier.CutByLabel, q.name, q.qtype)
			if res.Answer == nil {
				t.Errorf("%s: %s, no answer", what, outcome(res))
			} else if a := res.Answer.Records; len(a) != 1 || !bytes.Equal(a[0].RData, signed) {
				t.Errorf("%s: records %+v, want one with RDATA %x", what, a, signed)
			}
		}
	}
}

// TestSignedAnswer_Names: the owner of an answered record and the signer
// are the names as received if only the case of letters differs, and
// otherwise as a name read off the wire is written.
func TestSignedAnswer_Names(t *testing.T) {
	w := buildSignedAnswers(t)
	for _, tc := range []struct{ owner, signer, wantOwner, wantSigner string }{
		{"A.Test.", "Test.", "A.Test.", "Test."},
		{`\097.test.`, `te\115t.`, "a.test.", "test."},
		{"a..test.", "test..", "a.test.", "test."},
	} {
		q := question{"a.test.", types.TypeA}
		e := edits{q: func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
			for i, rr := range records {
				records[i] = relabel(rr, tc.owner)
				if rr.Type == types.TypeRRSIG {
					records[i].Value = strings.Replace(rr.Value, " test. ", " "+tc.signer+" ", 1)
				}
			}
			return records
		}}
		res := w.validate(t, edited{w.auth, e, map[question]int{}}, verifier.CutByLabel, q.name, q.qtype)
		if res.Answer == nil {
			t.Errorf("%s: %s, no answer", tc.owner, outcome(res))
			continue
		}
		if got := res.Answer.Records[0].Name; got != tc.wantOwner {
			t.Errorf("%s: name %q, want %q", tc.owner, got, tc.wantOwner)
		}
		if got := res.Answer.Signatures[0].Signer; got != tc.wantSigner {
			t.Errorf("%s: signer %q, want %q", tc.owner, got, tc.wantSigner)
		}
	}
}

// TestSignedAnswer_TTLUntilExpiry: the TTL is not above the time the
// signature has left.
func TestSignedAnswer_TTLUntilExpiry(t *testing.T) {
	const left = 90
	w := buildSignedAnswers(t)
	anchors, err := signer.RootAnchors(w.rootKSK)
	if err != nil {
		t.Fatal(err)
	}
	v, err := verifier.NewVerifier(verifier.WithResolver(w.auth), verifier.WithTrustAnchors(anchors),
		verifier.WithClock(func() time.Time { return expiration.Add(-left * time.Second) }))
	if err != nil {
		t.Fatal(err)
	}
	res := validate(t, v, "a.test.", types.TypeA)
	if res.Answer == nil || res.Answer.Records[0].TTL != left {
		t.Errorf("%s: answer %+v, want TTL %d", outcome(res), res.Answer, left)
	}
}

// TestSignedAnswer_ShiftedValidity: the validity window that is checked is
// the one that was signed. A date 2^32 seconds away encodes to the same
// octets, but it is no value of the field.
func TestSignedAnswer_ShiftedValidity(t *testing.T) {
	const cycle = 1 << 32 * time.Second
	date := func(at time.Time) string { return at.UTC().Format("20060102150405") }
	w := buildSignedAnswers(t)
	anchors, err := signer.RootAnchors(w.rootKSK)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		what                  string
		clock                 time.Time
		inception, expiration time.Time
	}{
		{"expired", expiration.AddDate(1, 0, 0), inception, expiration.Add(cycle)},
		{"not yet valid", inception.AddDate(-1, 0, 0), inception.Add(-cycle), expiration},
	} {
		r := shiftedSigs{w.auth, " " + date(tc.expiration) + " " + date(tc.inception) + " "}
		for _, m := range containModes {
			v, err := verifier.NewVerifier(verifier.WithResolver(r), verifier.WithTrustAnchors(anchors), verifier.WithZoneHandlers(),
				verifier.WithCutDiscovery(m.mode), verifier.WithClock(func() time.Time { return tc.clock }))
			if err != nil {
				t.Fatal(err)
			}
			for _, q := range []question{{"a.test.", types.TypeA}, {"gone.test.", types.TypeA}, {"a.test.", types.TypeMX}} {
				if got := outcome(validate(t, v, q.name, q.qtype)); !isRejected(got) {
					t.Errorf("%s %s: %s %s = %s", tc.what, m.name, q.name, types.RRTypeName(q.qtype), got)
				}
			}
		}
	}
}

// TestSignedAnswer_OneClass: an RRset has one class, which its signatures
// cover, so one of its records sent in another class is not answered.
func TestSignedAnswer_OneClass(t *testing.T) {
	w := buildSignedAnswers(t)
	q := question{"a.test.", types.TypeA}
	for changed := range 2 {
		e := edits{q: func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
			a := ofType(records, types.TypeA)
			a[changed] = relabel(a[changed], q.name)
			a[changed].Class = types.ClassCHAOS
			return append(a, ofType(records, types.TypeRRSIG)...)
		}}
		for _, m := range containModes {
			if got := answerText(w.validate(t, edited{w.auth, e, map[question]int{}}, m.mode, q.name, q.qtype)); !isRejected(got) {
				t.Errorf("%s, record %d in another class: %s", m.name, changed, got)
			}
		}
	}
}

// TestSignedAnswer_OnlyVerifiedSignatures: a signature that does not verify
// is not listed with the ones that do.
func TestSignedAnswer_OnlyVerifiedSignatures(t *testing.T) {
	w := buildSignedAnswers(t)
	q := question{"a.test.", types.TypeA}
	e := edits{q: func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
		sig := ofType(records, types.TypeRRSIG)[0]
		return append([]*zone.ResourceRecord{brokenSig(sig, map[int]string{sigFieldOriginalTTL: "7200"})}, records...)
	}}
	for _, m := range containModes {
		res := w.validate(t, edited{w.auth, e, map[question]int{}}, m.mode, q.name, q.qtype)
		if res.Answer == nil || len(res.Answer.Signatures) != 1 || res.Answer.Records[0].TTL != 3600 {
			t.Errorf("%s: %s, answer %+v, want the one signature that verifies", m.name, outcome(res), res.Answer)
		}
	}
}

// sigFieldOriginalTTL is the index of that field in an RRSIG's
// presentation form.
const sigFieldOriginalTTL = 3

// TestSignedAnswer_NumbersOutOfRange: a number a field cannot hold, equal
// to the signed one in the bits that it can, is not read as either of the
// two. Each number in the DNSSEC records of the answers is raised in turn.
func TestSignedAnswer_NumbersOutOfRange(t *testing.T) {
	const fields = 7 // of an RRSIG, the most numbers a record has next to each other
	for _, kind := range denialKinds {
		z := buildDenialZones(t, kind.nsec3)
		for _, m := range containModes {
			for _, q := range []question{
				{"www.test.", types.TypeA}, {"www.test.", types.TypeTXT}, {"nope.test.", types.TypeA}, {"q.w.test.", types.TypeA},
				{"www.child.test.", types.TypeA}, {"u.test.", types.TypeA}, {"child.test.", types.TypeDNSKEY},
			} {
				want := answerText(z.validate(t, z.auth, m.mode, q.name, q.qtype))
				for _, rrtype := range []uint16{types.TypeRRSIG, types.TypeDS, types.TypeDNSKEY, types.TypeNSEC3} {
					for field := range fields {
						for _, more := range []uint64{1 << 8, 1 << 16, 1 << 32} {
							for _, isAdded := range []bool{false, true} {
								r := raisedNumbers{z.auth, rrtype, field, more, isAdded}
								res, err := z.verifier(t, r, m.mode).Validate(context.Background(), q.name, q.qtype)
								if err != nil {
									continue // the record does not parse
								}
								if got := answerText(res); got != want && !isRejected(got) {
									t.Errorf("%s %s %s %s, %s field %d + %d, added %t: %q, want %q", kind.name, m.name, q.name,
										types.RRTypeName(q.qtype), types.RRTypeName(rrtype), field, more, isAdded, got, want)
								}
							}
						}
					}
				}
			}
		}
	}
}

// raisedNumbers answers as the authority does, with more added to one
// field of every record of a type, in its place or next to it.
type raisedNumbers struct {
	a       verifier.Resolver
	rrtype  uint16
	field   int
	more    uint64
	isAdded bool
}

func (r raisedNumbers) Query(ctx context.Context, name string, qtype uint16) (resolver.Response, error) {
	resp, err := r.a.Query(ctx, name, qtype)
	var out []*zone.ResourceRecord
	for _, rr := range resp.Records {
		words := strings.Fields(rr.Value)
		if rr.Type != r.rrtype || r.field >= len(words) {
			out = append(out, rr)
			continue
		}
		n, notNumber := strconv.ParseUint(words[r.field], 10, 32)
		if notNumber != nil {
			out = append(out, rr)
			continue
		}
		if r.isAdded {
			out = append(out, rr)
		}
		words[r.field] = strconv.FormatUint(n+r.more, 10)
		raised := relabel(rr, rr.Label)
		raised.Value = strings.Join(words, " ")
		out = append(out, raised)
	}
	resp.Records = out
	return resp, err
}

// shiftedSigs answers as the authority does, with window in place of the
// expiration and inception fields of every RRSIG.
type shiftedSigs struct {
	a      verifier.Resolver
	window string
}

func (r shiftedSigs) Query(ctx context.Context, name string, qtype uint16) (resolver.Response, error) {
	resp, err := r.a.Query(ctx, name, qtype)
	signed := fmt.Sprintf(" %d %d ", expiration.Unix(), inception.Unix())
	for i, rr := range resp.Records {
		if rr.Type == types.TypeRRSIG {
			resp.Records[i] = relabel(rr, rr.Label)
			resp.Records[i].Value = strings.Replace(rr.Value, signed, r.window, 1)
		}
	}
	return resp, err
}

// TestSignedAnswer_CaseOutsideNames: only the letter case of a name is
// kept as received. A record that carries its RDATA and another text for
// it is answered as the RDATA.
func TestSignedAnswer_CaseOutsideNames(t *testing.T) {
	w := buildSignedAnswers(t)
	q := question{"https.test.", types.TypeHTTPS}
	e := edits{q: func(records []*zone.ResourceRecord, _ int) []*zone.ResourceRecord {
		rdata := []byte{0, 1, 0, 0, 1, 0, 3, 2, 'h', '2'}
		rr, err := zone.NewResourceRecordWithRData(q.name, 3600, "IN", q.qtype, "1 . alpn=H2", rdata)
		if err != nil {
			t.Fatal(err)
		}
		return append(ofType(records, types.TypeRRSIG), rr)
	}}
	anchors, err := signer.RootAnchors(w.rootKSK)
	if err != nil {
		t.Fatal(err)
	}
	v, err := verifier.NewVerifier(verifier.WithResolver(edited{w.auth, e, map[question]int{}}),
		verifier.WithTrustAnchors(anchors), verifier.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	res := validate(t, v, q.name, q.qtype)
	if res.Answer == nil {
		t.Fatalf("%s, no answer", outcome(res))
	}
	if got := res.Answer.Records[0].Value; !strings.Contains(got, "h2") {
		t.Errorf("value %q, want that of the RDATA", got)
	}
}

// withTTL answers as the authority does, with ttl on every record.
type withTTL struct {
	a   verifier.Resolver
	ttl uint32
}

func (r withTTL) Query(ctx context.Context, name string, qtype uint16) (resolver.Response, error) {
	resp, err := r.a.Query(ctx, name, qtype)
	out := make([]*zone.ResourceRecord, len(resp.Records))
	for i, rr := range resp.Records {
		out[i] = relabel(rr, rr.Label)
		out[i].TTL = r.ttl
	}
	resp.Records = out
	return resp, err
}

// TestSignedAnswer_TTL: the TTL of an answer, of an alias and of the SOA
// of a denial is at most the one that was signed (RFC 4035 §5.3.3). A
// shorter one is kept as received.
func TestSignedAnswer_TTL(t *testing.T) {
	const signed, long, short = 3600, 1 << 30, 60
	w := buildSignedAnswers(t)
	for ttl, want := range map[uint32]uint32{long: signed, short: short} {
		r := withTTL{w.auth, ttl}
		res := w.validate(t, r, verifier.CutByLabel, "al.test.", types.TypeA)
		if len(res.Aliases) != 1 || res.Aliases[0].TTL != want {
			t.Errorf("TTL %d: aliases %+v, want TTL %d", ttl, res.Aliases, want)
		}
		if res.Answer == nil || res.Answer.Records[0].TTL != want {
			t.Errorf("TTL %d: answer %+v, want TTL %d", ttl, res.Answer, want)
		}
		res = w.validate(t, r, verifier.CutByLabel, "a.dn.test.", types.TypeA)
		if len(res.Aliases) != 1 || res.Aliases[0].Type != "dname" || res.Aliases[0].TTL != want {
			t.Errorf("TTL %d: aliases %+v, want a DNAME with TTL %d", ttl, res.Aliases, want)
		}
		res = w.validate(t, r, verifier.CutByLabel, "a.test.", types.TypeMX)
		if res.NegativeSOA == nil || res.NegativeSOA.TTL != want || res.NegativeSOA.NegativeTTL != want {
			t.Errorf("TTL %d: negative SOA %+v, want TTL %d", ttl, res.NegativeSOA, want)
		}
	}
}
