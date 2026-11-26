package jwks_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/NofiniteHQ/nid/go/internal/jwks"
)

func encodeJWK(t *testing.T, kid, use, alg string) (*rsa.PublicKey, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa keygen failed: %v", err)
	}
	n := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())
	return &priv.PublicKey, fmt.Sprintf(`{"kty":"RSA","kid":%q,"use":%q,"alg":%q,"n":%q,"e":%q}`, kid, use, alg, n, e)
}

func TestFetcherRotationRefreshAndCooldown(t *testing.T) {
	pub1, jwk1 := encodeJWK(t, "kid-1", "sig", "RS256")
	pub2, jwk2 := encodeJWK(t, "kid-2", "sig", "RS256")
	_, jwkEnc := encodeJWK(t, "kid-enc", "enc", "RS256")
	_, jwkPS256 := encodeJWK(t, "kid-ps256", "sig", "PS256")

	var serveRotated atomic.Bool
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if serveRotated.Load() {
			_, _ = fmt.Fprintf(w, `{"keys":[%s,%s]}`, jwk1, jwk2)
			return
		}
		_, _ = fmt.Fprintf(w, `{"keys":[%s,%s,%s]}`, jwk1, jwkEnc, jwkPS256)
	}))
	defer srv.Close()

	fetcher := jwks.NewFetcher(srv.URL, srv.Client())

	got1, err := fetcher.GetKey(context.Background(), "kid-1")
	if err != nil || got1.N.Cmp(pub1.N) != 0 {
		t.Fatalf("expected kid-1 key, got err=%v", err)
	}
	if _, err := fetcher.GetKey(context.Background(), "kid-enc"); err == nil {
		t.Fatalf("expected non-sig enc key to be ignored")
	}
	// First missing-kid lookup triggers 1 forced refresh; second missing-kid within cooldown hits cache without HTTP fetch.
	hitsAfterCooldown := hits.Load()
	if _, err := fetcher.GetKey(context.Background(), "kid-ps256"); err == nil {
		t.Fatalf("expected non-RS256 key to be ignored")
	}
	if hits.Load() != hitsAfterCooldown {
		t.Fatalf("expected anti-DoS cooldown to throttle repeated missing-kid refresh (hits %d -> %d)", hitsAfterCooldown, hits.Load())
	}

	// Simulate fresh fetcher noticing newly rotated key after initial fetch.
	serveRotated.Store(true)
	fetcher2 := jwks.NewFetcher(srv.URL, srv.Client())
	// Prime with pre-rotation response first
	serveRotated.Store(false)
	if _, err := fetcher2.GetKey(context.Background(), "kid-1"); err != nil {
		t.Fatalf("priming failed: %v", err)
	}
	// Now rotate at server and query kid-2 immediately
	serveRotated.Store(true)
	got2, err := fetcher2.GetKey(context.Background(), "kid-2")
	if err != nil || got2.N.Cmp(pub2.N) != 0 {
		t.Fatalf("expected unknown rotated kid-2 to trigger forced refresh, got err=%v", err)
	}
}
