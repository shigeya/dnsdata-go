package message_test

import (
	"errors"
	"testing"

	"github.com/shigeya/dnsdata-go/resolver/internal/message"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/wire"
)

// answerA is a complete response with one A record and the given flags.
func answerA(t *testing.T, flags uint16) []byte {
	t.Helper()
	name, err := wire.DomainNameToWire("www.example.com.")
	if err != nil {
		t.Fatal(err)
	}
	var b wire.Builder
	for _, v := range []uint16{0x1234, flags, 1, 1, 0, 0} {
		b.AppendUint16(v)
	}
	for range 2 {
		b.AppendBytes(name)
		b.AppendUint16(types.TypeA)
		b.AppendUint16(types.ClassIN)
	}
	b.AppendUint32(300)
	b.AppendUint16(4)
	b.AppendBytes([]byte{192, 0, 2, 1})
	return b.Clone()
}

// A response with the TC flag set is an error even when every record is
// there: the receiver cannot know that none is missing.
func TestToResponse_TruncatedIsAnError(t *testing.T) {
	const flags, tc = 0x8180, 0x0200

	resp, err := message.ToResponse(answerA(t, flags))
	if err != nil || len(resp.Records) != 1 {
		t.Fatalf("without TC: %+v, %v; want one record", resp, err)
	}

	resp, err = message.ToResponse(answerA(t, flags|tc))
	if !errors.Is(err, message.ErrTruncated) {
		t.Errorf("with TC: err = %v, want ErrTruncated", err)
	}
	if len(resp.Records) != 0 {
		t.Errorf("with TC: records = %v, want none", resp.Records)
	}
}

func TestIsTruncated(t *testing.T) {
	for _, c := range []struct {
		raw  []byte
		want bool
	}{
		{[]byte{0, 0, 0x02, 0}, true},
		{[]byte{0, 0, 0x81, 0x80}, false},
		{[]byte{0, 0, 0x02}, false}, // no whole flags field
		{nil, false},
	} {
		if got := message.IsTruncated(c.raw); got != c.want {
			t.Errorf("IsTruncated(% x) = %v, want %v", c.raw, got, c.want)
		}
	}
}
