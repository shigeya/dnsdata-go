package doh_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/shigeya/dnsdata-go/resolver/doh"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
)

const flagTC = 0x02 // in the third octet of the header

// newProvider returns the URL of a provider that answers every query
// with msg, and the number of queries it got.
func newProvider(t *testing.T, msg []byte) (string, *atomic.Int32) {
	t.Helper()
	count := new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		count.Add(1)
		w.Header().Set("Content-Type", doh.MediaType)
		_, _ = w.Write(msg)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, count
}

// truncatedAndComplete are the same answer with and without the TC flag;
// no record is missing from either.
func truncatedAndComplete(t *testing.T) (truncated, complete []byte) {
	t.Helper()
	complete = buildDNSResponse(t, "example.com.", types.TypeA, 300, []byte{192, 0, 2, 1})
	truncated = bytes.Clone(complete)
	truncated[2] |= flagTC
	return truncated, complete
}

// A truncated answer is that provider's failure: the next one is asked.
func TestClient_TruncatedFailsOver(t *testing.T) {
	truncated, complete := truncatedAndComplete(t)
	first, firstCount := newProvider(t, truncated)
	second, secondCount := newProvider(t, complete)

	resp, err := newClient(doh.WithProviders(first, second)).Resolve(context.Background(), "example.com.", types.TypeA)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(resp.Records) != 1 || resp.Records[0].Value != "192.0.2.1" {
		t.Errorf("records = %+v", resp.Records)
	}
	if firstCount.Load() != 1 || secondCount.Load() != 1 {
		t.Errorf("queries = %d, %d; want 1, 1", firstCount.Load(), secondCount.Load())
	}
}

func TestClient_TruncatedByEveryProvider(t *testing.T) {
	truncated, _ := truncatedAndComplete(t)
	url, _ := newProvider(t, truncated)
	c := newClient(doh.WithProviders(url))

	raw, err := c.Query(context.Background(), "example.com.", types.TypeA)
	if raw != nil || !errors.Is(err, doh.ErrTruncated) || !errors.Is(err, doh.ErrAllProvidersFailed) {
		t.Errorf("Query = % x, %v; want ErrAllProvidersFailed and ErrTruncated", raw, err)
	}
	if _, err := c.Resolve(context.Background(), "example.com.", types.TypeA); !errors.Is(err, doh.ErrTruncated) {
		t.Errorf("Resolve: %v, want ErrTruncated", err)
	}
}

// A truncated answer gives no verdict and does not stay in the cache.
func TestVerifier_TruncatedIsNotAVerdictNorCached(t *testing.T) {
	truncated, _ := truncatedAndComplete(t)
	url, count := newProvider(t, truncated)
	cache := verifier.NewMemoryCache()
	v, err := verifier.NewVerifier(
		verifier.WithResolver(verifier.ResolverFunc(newClient(doh.WithProviders(url)).Resolve)),
		verifier.WithCache(cache),
	)
	if err != nil {
		t.Fatal(err)
	}
	for i := int32(1); i <= 2; i++ {
		if _, err := v.Validate(context.Background(), "example.com.", types.TypeA); !errors.Is(err, verifier.ErrResolver) {
			t.Errorf("Validate %d: err = %v, want ErrResolver", i, err)
		}
		if got := count.Load(); got != i {
			t.Errorf("after Validate %d the provider got %d queries, want %d", i, got, i)
		}
	}
	if _, ok := cache.Get(".", types.TypeDNSKEY); ok {
		t.Error("the truncated answer is in the cache")
	}
}
