package nid_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/NofiniteHQ/nid/go"
	"github.com/golang-jwt/jwt/v5"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func generateTestRSA(t *testing.T, kid string) (*rsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	n := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())
	jwksJSON := []byte(fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":%q,"use":"sig","alg":"RS256","n":%q,"e":%q}]}`, kid, n, e))
	return priv, jwksJSON
}

func signTestJWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = kid
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("failed to sign JWT: %v", err)
	}
	return signed
}

func testAtHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func TestDefaultIdpURLAndVerifyTokenNormalization(t *testing.T) {
	priv, jwksJSON := generateTestRSA(t, "k-default")
	var requestedURL string

	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			requestedURL = req.URL.String()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(string(jwksJSON))),
			}, nil
		}),
	}

	client, err := nid.NewClient(nid.Config{
		ClientID:   "client-default",
		HTTPClient: httpClient,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if client.IdpURL() != nid.DefaultIdpURL || nid.DefaultIdpURL != "https://auth.nofinite.com" {
		t.Fatalf("unexpected default IdpURL: got %q, want %q", client.IdpURL(), "https://auth.nofinite.com")
	}

	tokenStr := signTestJWT(t, priv, "k-default", jwt.MapClaims{
		"sub":       "usr-1",
		"aud":       []string{"client-default"},
		"iss":       "https://auth.nofinite.com",
		"token_use": "access",
		"reg":       "in",
		"tid":       "org-1",
		"amr":       []string{"pwd", "mfa"},
		"scp":       []string{"openid", "profile"},
		"jti":       "jti-123",
		"exp":       time.Now().Add(time.Hour).Unix(),
	})

	session, err := client.VerifyToken(tokenStr)
	if err != nil {
		t.Fatalf("VerifyToken failed with empty IdpURL fallback: %v", err)
	}
	if requestedURL != "https://auth.nofinite.com/.well-known/jwks.json" {
		t.Fatalf("unexpected JWKS URL: %s", requestedURL)
	}
	if session.Subject != "usr-1" || session.Reg != "in" || session.TenantID != "org-1" || session.JTI != "jti-123" {
		t.Fatalf("unexpected session fields: %+v", session)
	}
	if len(session.AMR) != 2 || session.AMR[1] != "mfa" || len(session.Scopes) != 2 {
		t.Fatalf("unexpected AMR/Scopes: amr=%v scp=%v", session.AMR, session.Scopes)
	}
}

func TestTokenAuthMethods(t *testing.T) {
	assertionPriv, _ := generateTestRSA(t, "assertion-kid")

	tests := []struct {
		name           string
		authMethod     nid.TokenAuthMethod
		clientSecret   string
		privateKey     *rsa.PrivateKey
		checkRequest   func(t *testing.T, r *http.Request, form url.Values)
	}{
		{
			name:         "default client_secret_basic",
			clientSecret: "sec-123",
			checkRequest: func(t *testing.T, r *http.Request, form url.Values) {
				u, p, ok := r.BasicAuth()
				if !ok || u != "cid-1" || p != "sec-123" {
					t.Fatalf("expected Basic auth cid-1/sec-123, got ok=%v user=%q", ok, u)
				}
				if form.Get("client_secret") != "" {
					t.Fatalf("client_secret must not be duplicated in form body")
				}
			},
		},
		{
			name:         "explicit client_secret_post",
			authMethod:   nid.TokenAuthMethodPost,
			clientSecret: "sec-456",
			checkRequest: func(t *testing.T, r *http.Request, form url.Values) {
				if _, _, ok := r.BasicAuth(); ok {
					t.Fatalf("did not expect Basic auth for client_secret_post")
				}
				if form.Get("client_id") != "cid-1" || form.Get("client_secret") != "sec-456" {
					t.Fatalf("missing form credentials: %v", form)
				}
			},
		},
		{
			name:       "private_key_jwt RFC 7523",
			authMethod: nid.TokenAuthMethodPrivateKeyJWT,
			privateKey: assertionPriv,
			checkRequest: func(t *testing.T, r *http.Request, form url.Values) {
				if form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
					t.Fatalf("missing client_assertion_type")
				}
				rawAssertion := form.Get("client_assertion")
				if rawAssertion == "" {
					t.Fatalf("missing client_assertion")
				}
				tok, err := jwt.Parse(rawAssertion, func(token *jwt.Token) (any, error) {
					return &assertionPriv.PublicKey, nil
				}, jwt.WithValidMethods([]string{"RS256"}))
				if err != nil || !tok.Valid {
					t.Fatalf("invalid client_assertion JWT: %v", err)
				}
				claims := tok.Claims.(jwt.MapClaims)
				if claims["iss"] != "cid-1" || claims["sub"] != "cid-1" || claims["jti"] == "" {
					t.Fatalf("unexpected assertion claims: %+v", claims)
				}
				auds, _ := claims.GetAudience()
				if len(auds) == 0 || !strings.HasSuffix(auds[0], "/token") && !strings.HasSuffix(auds[0], "/revoke") {
					t.Fatalf("unexpected assertion audience: %v", auds)
				}
			},
		},
		{
			name:       "public PKCE client none",
			authMethod: nid.TokenAuthMethodNone,
			checkRequest: func(t *testing.T, r *http.Request, form url.Values) {
				if _, _, ok := r.BasicAuth(); ok {
					t.Fatalf("public client must not send Basic auth")
				}
				if form.Get("client_secret") != "" || form.Get("client_id") != "cid-1" {
					t.Fatalf("unexpected form for public client: %v", form)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" || r.URL.Path == "/revoke" {
					if err := r.ParseForm(); err != nil {
						t.Fatalf("ParseForm failed: %v", err)
					}
					tc.checkRequest(t, r, r.PostForm)
					if r.URL.Path == "/revoke" {
						w.WriteHeader(http.StatusOK)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"access_token":"at","id_token":"it","refresh_token":"rt","expires_in":3600,"token_type":"Bearer"}`))
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			defer srv.Close()

			cfg := nid.Config{
				ClientID:        "cid-1",
				ClientSecret:    tc.clientSecret,
				RedirectURI:     "https://app.example.com/cb",
				IdpURL:          srv.URL + "/",
				TokenAuthMethod: tc.authMethod,
				KeyID:           "assertion-kid",
				HTTPClient:      srv.Client(),
			}
			if tc.privateKey != nil {
				cfg.PrivateKey = tc.privateKey
			}
			client, err := nid.NewClient(cfg)
			if err != nil {
				t.Fatalf("NewClient failed: %v", err)
			}

			ts, err := client.ExchangeCode(context.Background(), "code-1", "verifier-1")
			if err != nil || ts.AccessToken != "at" {
				t.Fatalf("ExchangeCode failed: ts=%+v err=%v", ts, err)
			}
			if _, err := client.ExchangeRefreshToken(context.Background(), "rt"); err != nil {
				t.Fatalf("ExchangeRefreshToken failed: %v", err)
			}
			if err := client.RevokeToken(context.Background(), "rt"); err != nil {
				t.Fatalf("RevokeToken failed: %v", err)
			}
		})
	}
}

func TestVerifyAccessAndIDAndLogoutTokens(t *testing.T) {
	priv, jwksJSON := generateTestRSA(t, "k1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/jwks.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jwksJSON)
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                       "http://" + r.Host,
				"token_endpoint":               "http://" + r.Host + "/token",
				"jwks_uri":                     "http://" + r.Host + "/.well-known/jwks.json",
				"backchannel_logout_supported": true,
			})
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"code expired"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := nid.NewClient(nid.Config{
		ClientID:   "cid-app",
		IdpURL:     srv.URL,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	accessTok := signTestJWT(t, priv, "k1", jwt.MapClaims{
		"sub":       "u-1",
		"aud":       "cid-app",
		"iss":       srv.URL,
		"token_use": "access",
		"reg":       "in",
		"exp":       time.Now().Add(time.Hour).Unix(),
	})
	idTok := signTestJWT(t, priv, "k1", jwt.MapClaims{
		"sub":            "u-1",
		"aud":            "cid-app",
		"iss":            srv.URL,
		"token_use":      "id",
		"nonce":          "nonce-xyz",
		"at_hash":        testAtHash(accessTok),
		"email":          "ada@nofinite.com",
		"email_verified": true,
		"exp":            time.Now().Add(time.Hour).Unix(),
	})

	if _, err := client.VerifyAccessToken(context.Background(), accessTok); err != nil {
		t.Fatalf("VerifyAccessToken rejected valid access token: %v", err)
	}
	if _, err := client.VerifyAccessToken(context.Background(), idTok); !errors.Is(err, nid.ErrTokenTypeMismatch) {
		t.Fatalf("expected ErrTokenTypeMismatch for ID token passed to VerifyAccessToken, got %v", err)
	}
	idSess, err := client.VerifyIDToken(context.Background(), idTok, nid.VerifyIDTokenOptions{
		Nonce:       "nonce-xyz",
		AccessToken: accessTok,
	})
	if err != nil || !idSess.EmailVerified || idSess.Email != "ada@nofinite.com" {
		t.Fatalf("VerifyIDToken failed: sess=%+v err=%v", idSess, err)
	}
	if _, err := client.VerifyIDToken(context.Background(), idTok, nid.VerifyIDTokenOptions{Nonce: "wrong"}); !errors.Is(err, nid.ErrNonceMismatch) {
		t.Fatalf("expected ErrNonceMismatch, got %v", err)
	}
	if _, err := client.VerifyIDToken(context.Background(), idTok, nid.VerifyIDTokenOptions{AccessToken: "other"}); !errors.Is(err, nid.ErrAtHashMismatch) {
		t.Fatalf("expected ErrAtHashMismatch, got %v", err)
	}

	logoutTok := signTestJWT(t, priv, "k1", jwt.MapClaims{
		"iss": srv.URL,
		"sub": "u-1",
		"aud": "cid-app",
		"iat": time.Now().Unix(),
		"jti": "logout-jti-1",
		"sid": "sess-1",
		"events": map[string]any{
			"http://schemas.openid.net/event/backchannel-logout": map[string]any{},
		},
	})
	logoutClaims, err := client.VerifyLogoutToken(context.Background(), logoutTok)
	if err != nil || logoutClaims.SessionID != "sess-1" || logoutClaims.Subject != "u-1" {
		t.Fatalf("VerifyLogoutToken failed: claims=%+v err=%v", logoutClaims, err)
	}

	badLogoutWithNonce := signTestJWT(t, priv, "k1", jwt.MapClaims{
		"iss":   srv.URL,
		"sub":   "u-1",
		"aud":   "cid-app",
		"jti":   "logout-jti-2",
		"nonce": "forbidden",
		"events": map[string]any{
			"http://schemas.openid.net/event/backchannel-logout": map[string]any{},
		},
	})
	if _, err := client.VerifyLogoutToken(context.Background(), badLogoutWithNonce); err == nil {
		t.Fatalf("expected logout token containing nonce to be rejected")
	}

	// Verify structured OAuthError
	_, err = client.ExchangeCode(context.Background(), "expired-code", "verifier")
	var oauthErr *nid.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Code != "invalid_grant" || oauthErr.Description != "code expired" {
		t.Fatalf("expected structured OAuthError, got %v", err)
	}

	meta, err := client.Discover(context.Background())
	if err != nil || !meta.BackchannelLogoutSupported {
		t.Fatalf("Discover failed: meta=%+v err=%v", meta, err)
	}
}

func TestPKCEStateNonceAndURLBuilders(t *testing.T) {
	verifier, challenge, err := nid.GeneratePKCE()
	if err != nil || len(verifier) != 43 || len(challenge) != 43 {
		t.Fatalf("unexpected PKCE values: len(verifier)=%d len(challenge)=%d err=%v", len(verifier), len(challenge), err)
	}
	state, err := nid.GenerateState()
	if err != nil || len(state) != 43 {
		t.Fatalf("unexpected state: len=%d err=%v", len(state), err)
	}
	nonce, err := nid.GenerateNonce()
	if err != nil || len(nonce) != 43 || nonce == state {
		t.Fatalf("unexpected nonce: len=%d err=%v", len(nonce), err)
	}

	client, err := nid.NewClient(nid.Config{
		ClientID:    "cid",
		RedirectURI: "https://app.example.com/cb",
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	if _, err := client.BuildAuthCodeURL("", nid.AuthCodeOptions{}); !errors.Is(err, nid.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for empty state, got %v", err)
	}

	authURL, err := client.BuildAuthCodeURL(state, nid.AuthCodeOptions{
		Nonce:               nonce,
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		Scopes:              []string{"openid", "email"},
	})
	if err != nil {
		t.Fatalf("BuildAuthCodeURL failed: %v", err)
	}
	if !strings.Contains(authURL, "nonce="+nonce) || !strings.Contains(authURL, "code_challenge_method=S256") {
		t.Fatalf("unexpected auth URL: %s", authURL)
	}
	logoutURL := client.BuildLogoutURL(nid.LogoutOptions{
		IDTokenHint:           "id-tok",
		PostLogoutRedirectURI: "https://app.example.com/",
		State:                 "s1",
	})
	if !strings.Contains(logoutURL, "id_token_hint=id-tok") || !strings.Contains(logoutURL, "state=s1") {
		t.Fatalf("unexpected logout URL: %s", logoutURL)
	}
}
