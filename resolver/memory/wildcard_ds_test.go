package memory_test

import (
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec/signer"
	"github.com/shigeya/dnsdata-go/resolver/memory"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
)

// A DS RRset expanded from a wildcard needs the proof that every such RRset
// does (RFC 4035 §5.3.3, §5.3.4): that the next closer name does not exist.

const wildcardDSZone = `$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.1
sub.w NS ns.test.
`

const wildcardDSChild = `
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
www A 192.0.2.7
`

// buildWildcardDS is the root, test. with a DS at *.w.test. for the keys of
// both children, and the children: sub.w.test., delegated without a DS, and
// y.w.test., which test. does not have.
func buildWildcardDS(t *testing.T, nsec3 *signer.NSEC3Options) wildcardProof {
	t.Helper()
	opts := signer.Options{Inception: inception, Expiration: expiration, NSEC3: nsec3}
	rootKey := fixedKey(t, ".", "root-ksk", signer.FlagsKSK)
	tldKey := fixedKey(t, "test.", "test-ksk", signer.FlagsKSK)
	tldText := wildcardDSZone
	var zones []memory.Option
	for _, child := range []string{"sub.w.test.", "y.w.test."} {
		key := fixedKey(t, child, "wildcard-ds-child", signer.FlagsKSK)
		tldText += "*.w DS " + ds(t, key) + "\n"
		text := "$ORIGIN " + child + wildcardDSChild
		zones = append(zones, memory.WithZone(child, signWith(t, readZone(t, text), child, []*signer.Key{key}, opts)))
	}
	root := readZone(t, `. 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS `+ds(t, tldKey)+"\n")
	tld := signWith(t, readZone(t, tldText), "test.", []*signer.Key{tldKey}, opts)
	a, err := memory.New(append(zones,
		memory.WithZone(".", signWith(t, root, ".", []*signer.Key{rootKey}, opts)),
		memory.WithZone("test.", tld))...)
	if err != nil {
		t.Fatal(err)
	}
	return wildcardProof{auth: a, tld: tld, rootKSK: rootKey}
}

func TestWildcardDS(t *testing.T) {
	for _, kind := range denialKinds {
		w := buildWildcardDS(t, kind.nsec3)
		proven := "secure "
		if kind.optOut {
			// The span may hold an unsigned delegation (RFC 5155 §9.2).
			proven = "insecure " + verifier.CodeOptOut
		}
		missing := "bogus " + verifier.CodeWildcardProofMissing
		for _, tc := range []struct {
			what, child string
			denials     bool
			want        string
		}{
			{"proven", "y.w.test.", true, proven},
			{"without a proof", "y.w.test.", false, missing},
			{"the name exists", "sub.w.test.", true, missing},
		} {
			rrset, sigs := w.relabelledN(t, "*.w.test.", types.TypeDS, tc.child, 1)
			records := joined(rrset, sigs)
			if tc.denials {
				records = joined(records, w.denials())
			}
			for _, m := range containModes {
				r := scripted{a: w.auth, name: tc.child, qtype: types.TypeDS, records: records}
				res := w.validate(t, r, m.mode, "www."+tc.child, types.TypeA)
				got := res.Verdict.String() + " " + res.ReasonCode
				if kind.optOut && tc.child == "sub.w.test." && res.Verdict == verifier.VerdictInsecure {
					continue // its unsigned delegation is in an Opt-Out span
				}
				if got != tc.want {
					t.Errorf("%s %s, %s: %s (%s), want %s", kind.name, m.name, tc.what, got, res.BogusReason, tc.want)
				}
			}
		}
	}
}
