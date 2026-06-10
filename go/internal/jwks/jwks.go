package jwks

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"
)

// Fetcher handles fetching and caching JWKS keys from the IdP.
type Fetcher struct {
	url    string
	client *http.Client
	
	mu        sync.RWMutex
	keys      map[string]*rsa.PublicKey
	expiresAt time.Time
}

type jwksResponse struct {
	Keys []struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		Alg string `json:"alg"`
		Use string `json:"use"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

// NewFetcher creates a new JWKS fetcher.
func NewFetcher(jwksURL string) *Fetcher {
	return &Fetcher{
		url: jwksURL,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
		keys: make(map[string]*rsa.PublicKey),
	}
}

// GetKey returns the RSA public key for the given kid.
func (f *Fetcher) GetKey(kid string) (*rsa.PublicKey, error) {
	f.mu.RLock()
	key, ok := f.keys[kid]
	valid := time.Now().Before(f.expiresAt)
	f.mu.RUnlock()

	if ok && valid {
		return key, nil
	}

	// Fetch keys if missing or expired
	if err := f.refreshKeys(); err != nil {
		// Return stale key if available, otherwise fail
		if ok {
			return key, nil
		}
		return nil, fmt.Errorf("failed to fetch JWKS: %w", err)
	}

	f.mu.RLock()
	key, ok = f.keys[kid]
	f.mu.RUnlock()

	if !ok {
		return nil, errors.New("key not found in JWKS")
	}

	return key, nil
}

func (f *Fetcher) refreshKeys() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	// Double check
	if time.Now().Before(f.expiresAt) {
		return nil
	}

	req, err := http.NewRequest(http.MethodGet, f.url, nil)
	if err != nil {
		return err
	}

	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	var payload jwksResponse
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return err
	}

	newKeys := make(map[string]*rsa.PublicKey)
	for _, key := range payload.Keys {
		if key.Kty != "RSA" {
			continue
		}

		nBytes, err := base64.RawURLEncoding.DecodeString(key.N)
		if err != nil {
			continue
		}

		eBytes, err := base64.RawURLEncoding.DecodeString(key.E)
		if err != nil {
			continue
		}

		e := int(big.NewInt(0).SetBytes(eBytes).Int64())
		n := big.NewInt(0).SetBytes(nBytes)

		newKeys[key.Kid] = &rsa.PublicKey{
			N: n,
			E: e,
		}
	}

	f.keys = newKeys
	f.expiresAt = time.Now().Add(1 * time.Hour) // Cache for 1 hour

	return nil
}
