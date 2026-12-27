package dot_test

import (
	"context"
	"errors"
	"testing"

	"github.com/shigeya/dnsdata-go/resolver/dot"
	"github.com/shigeya/dnsdata-go/types"
)

// A reply with the TC flag set is that server's failure, even with every
// record there: the next server is asked, and without one the query
// fails.
func TestClient_TruncatedReply(t *testing.T) {
	const flagTC = 0x0200
	cert, pool := testCert(t)
	truncated := startDoTListener(t, cert, func(q []byte) []byte { return answerA(t, q, flagTC) })
	complete := startDoTListener(t, cert, func(q []byte) []byte { return answerA(t, q, 0) })

	resp, err := newClient(pool, truncated, complete).Resolve(context.Background(), "www.example.com.", types.TypeA)
	if err != nil || len(resp.Records) != 1 {
		t.Errorf("with a second server: %+v, %v; want one record", resp, err)
	}

	_, err = newClient(pool, truncated).Query(context.Background(), "www.example.com.", types.TypeA)
	for _, want := range []error{dot.ErrTruncated, dot.ErrDoT, dot.ErrAllServersFailed} {
		if !errors.Is(err, want) {
			t.Errorf("err = %v, want %v", err, want)
		}
	}
}
