package verifier_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
)

// The digest of a trust anchor is hexadecimal in which white space is allowed
// (RFC 4034 §5.3). They are written by hand, so the reason names one that is
// not read. The same cases are in dnsdata-js and dnsdata-rs.

// validateWithDigests validates with one anchor for each text, in which
// DIGEST, HEAD and TAIL stand for the right digest and its two parts.
func validateWithDigests(t *testing.T, texts ...string) (*verifier.Result, dnssec.AnchorDS) {
	t.Helper()
	resolver, anchors := buildChain(t)
	good := anchors.DS[0]
	fill := strings.NewReplacer("DIGEST", good.Digest, "HEAD", good.Digest[:9], "TAIL", good.Digest[9:])
	set := &dnssec.RootAnchors{Source: "test"}
	for _, text := range texts {
		a := good
		a.Digest = fill.Replace(text)
		set.DS = append(set.DS, a)
	}
	v, err := verifier.NewVerifier(verifier.WithResolver(resolver), verifier.WithTrustAnchors(set))
	if err != nil {
		t.Fatal(err)
	}
	res, err := v.Validate(context.Background(), "www.example.com.", types.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	return res, good
}

func TestTrustAnchorDigest_WhiteSpace(t *testing.T) {
	for _, text := range []string{
		"DIGEST", "HEAD TAIL", "HEAD    TAIL", "HEAD\tTAIL", "HEAD\nTAIL", "HEAD\r\nTAIL", "HEAD\n\t\t  TAIL",
		" DIGEST", "DIGEST ", "DIGEST\n", "\r\n\tDIGEST\r\n",
	} {
		res, _ := validateWithDigests(t, text)
		if res.Verdict != verifier.VerdictSecure {
			t.Errorf("%q: %s (%s), want secure", text, res.Verdict, res.BogusReason)
		}
	}
}

func TestTrustAnchorDigest_NotRead(t *testing.T) {
	for _, text := range []string{
		"DIGEST0", "DIGEST 0", "DIGESTzz", "HEAD zz TAIL", "0xDIGEST", "HEAD:TAIL", "HEAD\vTAIL", "HEAD\u00a0TAIL", "( DIGEST )",
	} {
		res, good := validateWithDigests(t, text)
		if res.Verdict != verifier.VerdictBogus || res.ReasonCode != verifier.CodeTrustAnchorMismatch {
			t.Errorf("%q: %s (%s), want bogus", text, res.Verdict, res.ReasonCode)
		}
		want := fmt.Sprintf("verifier: root KSK does not match any trust anchor; the digest of the anchor with key tag %d is not hexadecimal: \"", good.KeyTag)
		if !strings.HasPrefix(res.BogusReason, want) {
			t.Errorf("%q: reason %q, want it to begin with %q", text, res.BogusReason, want)
		}
		// Another anchor still counts.
		for _, both := range [][]string{{text, "DIGEST"}, {"DIGEST", text}} {
			if res, _ := validateWithDigests(t, both...); res.Verdict != verifier.VerdictSecure {
				t.Errorf("%q: %s (%s), want secure", both, res.Verdict, res.BogusReason)
			}
		}
	}
}

func TestTrustAnchorDigest_Empty(t *testing.T) {
	for _, text := range []string{"", " ", "\r\n\t"} {
		res, good := validateWithDigests(t, text)
		want := fmt.Sprintf("verifier: root KSK does not match any trust anchor; the digest of the anchor with key tag %d is empty", good.KeyTag)
		if res.Verdict != verifier.VerdictBogus || res.ReasonCode != verifier.CodeTrustAnchorMismatch || res.BogusReason != want {
			t.Errorf("%q: %s (%s) %q, want bogus %q", text, res.Verdict, res.ReasonCode, res.BogusReason, want)
		}
		for _, both := range [][]string{{text, "DIGEST"}, {"DIGEST", text}} {
			if res, _ := validateWithDigests(t, both...); res.Verdict != verifier.VerdictSecure {
				t.Errorf("%q: %s (%s), want secure", both, res.Verdict, res.BogusReason)
			}
		}
	}
}

// An anchor that is read but does not match is not named.
func TestTrustAnchorDigest_ReadButOther(t *testing.T) {
	for _, text := range []string{"HEAD0", "00", "HEAD\n0"} {
		res, _ := validateWithDigests(t, text)
		if want := "verifier: root KSK does not match any trust anchor"; res.Verdict != verifier.VerdictBogus || res.BogusReason != want {
			t.Errorf("%q: %s %q, want bogus %q", text, res.Verdict, res.BogusReason, want)
		}
	}
}
