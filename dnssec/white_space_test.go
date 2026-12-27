package dnssec

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// White space is allowed within the digest of a DS, the key of a DNSKEY and
// the signature of an RRSIG (RFC 4034 §5.3, §2.2, §3.2), and not within the
// salt and the hash of an NSEC3 (RFC 5155 §3.3).

const (
	spaceHex  = "abababababababababababababababababababababababababababababababab"
	spaceB64  = "AQIDBAUG/+8="
	spaceHash = "0123456789ABCDEFGHIJKLMNOPQRSTUV"
)

// spaceParsers read a value with text in the place of the octets.
var spaceParsers = map[string]struct {
	good  string
	parse func(text string) ([]byte, error)
}{
	"DS": {spaceHex, func(text string) ([]byte, error) {
		r, err := ParseDS(nil, "1 13 2 "+text)
		if err != nil {
			return nil, err
		}
		return r.Digest, nil
	}},
	"DNSKEY": {spaceB64, func(text string) ([]byte, error) {
		r, err := ParseDNSKey(nil, "257 3 13 "+text)
		if err != nil {
			return nil, err
		}
		return r.KeyData, nil
	}},
	"RRSIG": {spaceB64, func(text string) ([]byte, error) {
		r, err := ParseRRSig(nil, "A 13 2 60 2000000000 1 1 example. "+text)
		if err != nil {
			return nil, err
		}
		return r.Signature, nil
	}},
}

func TestWhiteSpace_WithinDigestKeyAndSignature(t *testing.T) {
	for name, p := range spaceParsers {
		want, err := p.parse(p.good)
		if err != nil {
			t.Fatal(name, err)
		}
		for _, s := range []string{" ", "    ", "\t", "\n", "\r", "\r\n", "\n\t\t  "} {
			for _, text := range []string{
				p.good[:7] + s + p.good[7:], p.good[:8] + s + p.good[8:], strings.Join(strings.Split(p.good, ""), s), s + p.good + s,
			} {
				if got, err := p.parse(text); err != nil || !bytes.Equal(got, want) {
					t.Errorf("%s %q: %x, %v", name, text, got, err)
				}
			}
		}
	}
}

// White space makes nothing else readable.
func TestWhiteSpace_OtherTextStaysRefused(t *testing.T) {
	for name, p := range spaceParsers {
		head, tail := p.good[:8], p.good[8:]
		for _, text := range []string{
			"", " ", head + "\v" + tail, head + "\u00a0" + tail, head + "\ufeff" + tail, head + "\n!\n" + tail,
			head + "\n" + tail + "\n0", head + "\n" + tail + " =", head + " = " + tail, head + "\n" + tail[:len(tail)-1],
			head + " ; x\n" + tail, "( " + head + "\n" + tail + " )",
		} {
			if got, err := p.parse(text); !errors.Is(err, ErrPresentationFormat) {
				t.Errorf("%s %q: %x, %v, want ErrPresentationFormat", name, text, got, err)
			}
		}
	}
}

// There it ends the field, so the parts are not put together.
func TestWhiteSpace_NotWithinSaltAndHash(t *testing.T) {
	good, err := ParseNSEC3(nil, "1 0 1 abcd "+spaceHash+" A")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{" ", "\t", "\n", "\r\n"} {
		for _, value := range []string{
			"1 0 1 ab" + s + "cd " + spaceHash + " A", "1 0 1 abcd " + spaceHash[:8] + s + spaceHash[8:] + " A",
		} {
			got, err := ParseNSEC3(nil, value)
			if err == nil && bytes.Equal(got.Salt, good.Salt) && bytes.Equal(got.NextHashedOwner, good.NextHashedOwner) {
				t.Errorf("NSEC3 %q is read as if it had no space", value)
			}
		}
	}
}
