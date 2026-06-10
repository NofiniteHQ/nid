package nid_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/NofiniteHQ/nid/go"
)

func TestVerifyToken(t *testing.T) {
	// Generate an RSA key pair for testing
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	pub := privateKey.Public().(*rsa.PublicKey)
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	e := base64.RawURLEncoding.EncodeToString(eBytes)

	jwksJSON := []byte(fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"test-kid","use":"sig","n":"%s","e":"%s"}]}`, n, e))

	// Start a mock JWKS server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(jwksJSON)
	}))
	defer ts.Close()

	// Initialize the Nofinite client pointing to the mock server
	client, err := nid.NewClient(nid.Config{
		ClientID: "test-client",
		IdpURL:   ts.URL, // In testing, the IdP URL is the mock server base URL
	})
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}

	// Wait a moment for JWKS to be fetched
	time.Sleep(100 * time.Millisecond)

	// Create a test JWT
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub":   "user123",
		"aud":   []string{"test-client"},
		"iss":   ts.URL,
		"exp":   time.Now().Add(time.Hour).Unix(),
		"tid":   "tenant456",
		"email": "test@example.com",
	})
	token.Header["kid"] = "test-kid"

	tokenString, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatalf("Failed to sign token: %v", err)
	}

	// Verify the token using the SDK
	session, err := client.VerifyToken(tokenString)
	if err != nil {
		t.Fatalf("VerifyToken failed: %v", err)
	}

	if session.Subject != "user123" {
		t.Errorf("Expected subject 'user123', got '%s'", session.Subject)
	}
	if session.TenantID != "tenant456" {
		t.Errorf("Expected tenant 'tenant456', got '%s'", session.TenantID)
	}
}

func TestExchangeCode(t *testing.T) {
	// Start a mock token server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"access_token": "mock-access-token", "id_token": "mock-id-token", "expires_in": 3600, "token_type": "Bearer"}`))
			return
		}
		if r.URL.Path == "/.well-known/jwks.json" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"keys":[]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	client, err := nid.NewClient(nid.Config{
		ClientID:     "test-client",
		ClientSecret: "test-secret",
		IdpURL:       ts.URL,
		HTTPClient:   ts.Client(), // Use test server's client
	})
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}

	tokens, err := client.ExchangeCode(context.Background(), "mock-code", "mock-verifier")
	if err != nil {
		t.Fatalf("ExchangeCode failed: %v", err)
	}

	if tokens.AccessToken != "mock-access-token" {
		t.Errorf("Expected mock-access-token, got %s", tokens.AccessToken)
	}
}
