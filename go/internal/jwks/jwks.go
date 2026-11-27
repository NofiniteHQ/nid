package jwks

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const (
	defaultCacheTTL     = 1 * time.Hour
	defaultCooldown     = 30 * time.Second
	maxJWKSResponseSize = 1 << 20 // 1 MiB
)

// Fetcher fetches, filters, and caches RS256 public keys from an OIDC JWKS endpoint.
type Fetcher struct {
	url      string
	client   *http.Client
	ttl      time.Duration
	cooldown time.Duration

	mu               sync.RWMutex
	keys             map[string]*rsa.PublicKey
	expiresAt        time.Time
	lastForceRefresh time.Time
}

type jwksResponse struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// NewFetcher creates a JWKS fetcher sharing the supplied HTTP client.
// When client is nil, a default 10-second timeout client is used.
func NewFetcher(jwksURL string, client *http.Client) *Fetcher {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &Fetcher{
		url:      jwksURL,
		client:   client,
		ttl:      defaultCacheTTL,
		cooldown: defaultCooldown,
		keys:     make(map[string]*rsa.PublicKey),
	}
}

// GetKey resolves the RSA public key for kid, refreshing expired caches or
// forcing a cooldown-throttled refresh when an unknown rotated kid is requested.
func (f *Fetcher) GetKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if kid == "" {
		return nil, errors.New("jwks: missing key id")
	}

	now := time.Now()
	f.mu.RLock()
	key, ok := f.keys[kid]
	valid := now.Before(f.expiresAt)
	f.mu.RUnlock()

	if ok && valid {
		return key, nil
	}

	if err := f.refreshKeys(ctx, !ok); err != nil {
		if ok {
			return key, nil
		}
		return nil, fmt.Errorf("jwks: failed to fetch keys: %w", err)
	}

	f.mu.RLock()
	key, ok = f.keys[kid]
	f.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("jwks: key %q not found", kid)
	}
	return key, nil
}

func (f *Fetcher) refreshKeys(ctx context.Context, missingKid bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	now := time.Now()
	expired := !now.Before(f.expiresAt)
	if !expired {
		if !missingKid {
			return nil
		}
		if !f.lastForceRefresh.IsZero() && now.Sub(f.lastForceRefresh) < f.cooldown {
			return nil
		}
	}

	if missingKid && !expired {
		f.lastForceRefresh = now
	}

	if ctx == nil {
		ctx = context.Background()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer closeBody(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSResponseSize))
	if err != nil {
		return err
	}

	var payload jwksResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		return err
	}

	newKeys := make(map[string]*rsa.PublicKey, len(payload.Keys))
	for i := range payload.Keys {
		entry := &payload.Keys[i]
		pub, ok := parseRSASigKey(entry)
		if !ok {
			continue
		}
		newKeys[entry.Kid] = pub
	}

	f.keys = newKeys
	f.expiresAt = time.Now().Add(f.ttl)
	return nil
}

func parseRSASigKey(entry *jwkEntry) (*rsa.PublicKey, bool) {
	if entry.Kid == "" || entry.Kty != "RSA" {
		return nil, false
	}
	if entry.Use != "" && entry.Use != "sig" {
		return nil, false
	}
	if entry.Alg != "" && entry.Alg != "RS256" {
		return nil, false
	}

	nBytes, err := base64.RawURLEncoding.DecodeString(entry.N)
	if err != nil || len(nBytes) == 0 {
		return nil, false
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(entry.E)
	if err != nil || len(eBytes) == 0 {
		return nil, false
	}

	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() {
		return nil, false
	}
	eInt64 := eBig.Int64()
	if eInt64 <= 1 || eInt64 > math.MaxInt32 {
		return nil, false
	}

	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(eInt64),
	}, true
}

func closeBody(c io.Closer) {
	if err := c.Close(); err != nil {
		return
	}
}
