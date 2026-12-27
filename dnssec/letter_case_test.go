package dnssec

import (
	"bytes"
	"strings"
	"testing"
)

// The hashes of an NSEC3 are base32hex, whose letters are those of ASCII
// (RFC 4648 §7). Unicode has others with an upper case in ASCII: U+0131
// (I) and U+017F (S).

func TestNSEC3Hash_OnlyASCIILettersHaveTwoCases(t *testing.T) {
	const small = "0123456789abcdefghijklmnopqrstuv"
	read := map[string]func(hash string) ([]byte, error){
		"next hashed owner": func(hash string) ([]byte, error) {
			r, err := ParseNSEC3(nil, "1 0 0 - "+hash+" A")
			if err != nil {
				return nil, err
			}
			return r.NextHashedOwner, nil
		},
		"owner": func(hash string) ([]byte, error) { return OwnerHashFromName(hash + ".example.") },
	}
	for name, f := range read {
		want, err := f(small)
		if err != nil {
			t.Fatal(name, err)
		}
		if got, err := f(strings.ToUpper(small)); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s in capitals: %x, %v, want %x", name, got, err, want)
		}
		for letter, other := range map[string]string{"i": "\u0131", "s": "\u017f", "k": "\u212a"} {
			if got, err := f(strings.Replace(small, letter, other, 1)); err == nil {
				t.Errorf("%s with %q for %q is read: %x", name, other, letter, got)
			}
		}
	}
}
