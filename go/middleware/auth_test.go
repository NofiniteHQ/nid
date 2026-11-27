package middleware_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NofiniteHQ/nid/go"
	"github.com/NofiniteHQ/nid/go/middleware"
	"github.com/golang-jwt/jwt/v5"
)

func setupMiddlewareTestClient(t *testing.T) (*nid.Client, *rsa.PrivateKey, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa keygen: %v", err)
	}
	n := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())
	jwksJSON := fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"mw-kid","use":"sig","alg":"RS256","n":%q,"e":%q}]}`, n, e)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(jwksJSON))
	}))
	t.Cleanup(srv.Close)

	client, err := nid.NewClient(nid.Config{
		ClientID:   "svc-api",
		IdpURL:     srv.URL,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client, priv, srv.URL
}

func makeSignedJWT(t *testing.T, priv *rsa.PrivateKey, iss, tokenUse string, extra jwt.MapClaims) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub":       "usr-99",
		"aud":       "svc-api",
		"iss":       iss,
		"token_use": tokenUse,
		"exp":       time.Now().Add(time.Hour).Unix(),
	}
	for k, v := range extra {
		claims[k] = v
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = "mw-kid"
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("SignedString: %v", err)
	}
	return signed
}

func TestRequireAuthAndGuards(t *testing.T) {
	client, priv, iss := setupMiddlewareTestClient(t)

	accessTok := makeSignedJWT(t, priv, iss, "access", jwt.MapClaims{
		"tid": "org-123",
		"scp": []string{"openid", "read:projects", "write:projects"},
		"amr": []string{"pwd", "mfa"},
	})
	idTok := makeSignedJWT(t, priv, iss, "id", jwt.MapClaims{
		"tid": "org-123",
	})

	protected := middleware.RequireAuth(client)(
		middleware.RequireScopes("read:projects", "write:projects")(
			middleware.RequireTenant(func(r *http.Request) string {
				return r.Header.Get("X-Tenant-ID")
			})(
				middleware.RequireAMR("mfa")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					sess, err := nid.SessionFromContext(r.Context())
					if err != nil {
						t.Fatalf("SessionFromContext: %v", err)
					}
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(sess.Subject))
				})),
			),
		),
	)

	// 1. Missing Authorization
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects", http.NoBody)
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing header, got %d", rec.Code)
	}

	// 2. ID token rejected as Bearer token and internal error not leaked
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+idTok)
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when presenting ID token to API middleware, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "unexpected token_use") {
		t.Fatalf("internal verification detail leaked in HTTP response: %s", rec.Body.String())
	}

	// 3. Tenant mismatch returns 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+accessTok)
	req.Header.Set("X-Tenant-ID", "org-other")
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for tenant mismatch, got %d", rec.Code)
	}

	// 4. Full happy path returns 200
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+accessTok)
	req.Header.Set("X-Tenant-ID", "org-123")
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "usr-99" {
		t.Fatalf("expected 200 usr-99, got %d %q", rec.Code, rec.Body.String())
	}

	// 5. OptionalAuth allows unauthenticated requests
	optional := middleware.OptionalAuth(client)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := nid.SessionFromContext(r.Context())
		if err == nil {
			_, _ = w.Write([]byte("auth"))
			return
		}
		_, _ = w.Write([]byte("anon"))
	}))
	rec = httptest.NewRecorder()
	optional.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/public", http.NoBody))
	if rec.Code != http.StatusOK || rec.Body.String() != "anon" {
		t.Fatalf("OptionalAuth failed on anonymous request: %d %q", rec.Code, rec.Body.String())
	}
}
