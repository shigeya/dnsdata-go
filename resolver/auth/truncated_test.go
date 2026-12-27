package auth_test

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shigeya/dnsdata-go/resolver/auth"
	"github.com/shigeya/dnsdata-go/types"
)

// startTruncatingServer answers over UDP with the TC flag set, and over
// TCP on the same port with a complete answer whose flag is tcpTC.
func startTruncatingServer(t *testing.T, tcpTC bool) (addr string, tcpQueries *atomic.Int32) {
	t.Helper()
	tcpQueries = new(atomic.Int32)
	rdata := []byte{192, 0, 2, 5}
	addr = startTCPListener(t, func(query []byte) []byte {
		tcpQueries.Add(1)
		resp := buildResponseTo(t, query, "example.com.", types.TypeA, 300, rdata, false)
		if tcpTC {
			resp[2] |= 0x02
		}
		return resp
	})
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Skipf("port collision (UDP/TCP same port): %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteTo(buildResponseTo(t, buf[:n], "example.com.", types.TypeA, 300, rdata, true), from)
		}
	}()
	return addr, tcpQueries
}

func truncatedClient(servers ...string) *auth.Client {
	return auth.NewClient(auth.WithServers(servers...), auth.WithTimeout(2*time.Second))
}

// A truncated UDP reply is retried on TCP before it can be an error.
func TestClient_TruncatedUDPIsRetriedOnTCP(t *testing.T) {
	addr, tcpQueries := startTruncatingServer(t, false)
	resp, err := truncatedClient(addr).Resolve(context.Background(), "example.com.", types.TypeA)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(resp.Records) != 1 || resp.Records[0].Value != "192.0.2.5" {
		t.Errorf("records = %+v", resp.Records)
	}
	if got := tcpQueries.Load(); got != 1 {
		t.Errorf("TCP queries = %d, want 1", got)
	}
}

// A TCP reply with the flag is that server's failure, even with every
// record there: the next server is asked, and without one the query
// fails.
func TestClient_TruncatedTCP(t *testing.T) {
	t.Run("next server", func(t *testing.T) {
		truncated, _ := startTruncatingServer(t, true)
		complete := startDroppingUDPServer(t, 0)
		resp, err := truncatedClient(truncated, complete.addr).Resolve(context.Background(), "example.com.", types.TypeA)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if len(resp.Records) != 1 || resp.Records[0].Value != "192.0.2.1" {
			t.Errorf("records = %+v", resp.Records)
		}
	})
	t.Run("no other server", func(t *testing.T) {
		truncated, tcpQueries := startTruncatingServer(t, true)
		_, err := truncatedClient(truncated).Query(context.Background(), "example.com.", types.TypeA)
		for _, want := range []error{auth.ErrTruncated, auth.ErrAuth, auth.ErrAllServersFailed} {
			if !errors.Is(err, want) {
				t.Errorf("err = %v, want %v", err, want)
			}
		}
		if got := tcpQueries.Load(); got != 1 {
			t.Errorf("TCP queries = %d, want 1", got)
		}
	})
}
