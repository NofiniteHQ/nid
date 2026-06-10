package nid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/NofiniteHQ/nid/go/internal/jwks"
)

const defaultIdpURL = "https://nofinite.com"

// Client is the core Nofinite Auth client.
type Client struct {
	config Config
	jwks   *jwks.Fetcher
}

// NewClient initializes a new Nid Client.
// It automatically fetches and caches the JWKS public keys for fast local token validation.
func NewClient(cfg Config) (*Client, error) {
	if cfg.ClientID == "" {
		return nil, errors.New("nid: ClientID is required")
	}

	idpURL := cfg.IdpURL
	if idpURL == "" {
		idpURL = defaultIdpURL
	}
	idpURL = strings.TrimSuffix(idpURL, "/")

	if cfg.HTTPClient == nil {
		cfg.HTTPClient = http.DefaultClient
	}

	jwksURL := idpURL + "/.well-known/jwks.json"

	return &Client{
		config: cfg,
		jwks:   jwks.NewFetcher(jwksURL),
	}, nil
}

// AuthCodeURL returns the authorization URL to redirect users to the IdP.
func (c *Client) AuthCodeURL(state string, opts AuthCodeOptions) string {
	idpURL := c.config.IdpURL
	if idpURL == "" {
		idpURL = defaultIdpURL
	}
	idpURL = strings.TrimSuffix(idpURL, "/")

	u, _ := url.Parse(idpURL + "/authorize")
	q := u.Query()
	q.Set("client_id", c.config.ClientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", c.config.RedirectURI)
	q.Set("state", state)

	if opts.CodeChallenge != "" {
		q.Set("code_challenge", opts.CodeChallenge)
		method := opts.CodeChallengeMethod
		if method == "" {
			method = "S256"
		}
		q.Set("code_challenge_method", method)
	}

	scopes := opts.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	q.Set("scope", strings.Join(scopes, " "))

	u.RawQuery = q.Encode()
	return u.String()
}

// ExchangeCode exchanges the authorization code for a TokenSet.
func (c *Client) ExchangeCode(ctx context.Context, code string, codeVerifier string) (*TokenSet, error) {
	idpURL := c.config.IdpURL
	if idpURL == "" {
		idpURL = defaultIdpURL
	}
	idpURL = strings.TrimSuffix(idpURL, "/")

	data := url.Values{}
	data.Set("grant_type", "authorization_code")
	data.Set("client_id", c.config.ClientID)
	data.Set("client_secret", c.config.ClientSecret)
	data.Set("code", code)
	data.Set("redirect_uri", c.config.RedirectURI)
	
	if codeVerifier != "" {
		data.Set("code_verifier", codeVerifier)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, idpURL+"/token", strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.config.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nid: token exchange failed with status %d", resp.StatusCode)
	}

	var tokens TokenSet
	if err := json.NewDecoder(resp.Body).Decode(&tokens); err != nil {
		return nil, err
	}

	return &tokens, nil
}

// GetUserInfo fetches the user profile from the IdP.
func (c *Client) GetUserInfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	idpURL := c.config.IdpURL
	if idpURL == "" {
		idpURL = defaultIdpURL
	}
	idpURL = strings.TrimSuffix(idpURL, "/")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, idpURL+"/userinfo", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := c.config.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to get user info, status: %d", resp.StatusCode)
	}

	var ui UserInfo
	if err := json.NewDecoder(resp.Body).Decode(&ui); err != nil {
		return nil, err
	}
	return &ui, nil
}

// ExchangeRefreshToken exchanges a refresh token for a new TokenSet.
func (c *Client) ExchangeRefreshToken(ctx context.Context, refreshToken string) (*TokenSet, error) {
	idpURL := c.config.IdpURL
	if idpURL == "" {
		idpURL = defaultIdpURL
	}
	idpURL = strings.TrimSuffix(idpURL, "/")

	data := url.Values{}
	data.Set("grant_type", "refresh_token")
	data.Set("client_id", c.config.ClientID)
	data.Set("client_secret", c.config.ClientSecret)
	data.Set("refresh_token", refreshToken)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, idpURL+"/token", strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.config.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to refresh token, status: %d", resp.StatusCode)
	}

	var ts TokenSet
	if err := json.NewDecoder(resp.Body).Decode(&ts); err != nil {
		return nil, err
	}
	return &ts, nil
}

// RevokeToken invalidates a token at the IdP (RFC 7009).
func (c *Client) RevokeToken(ctx context.Context, token string) error {
	idpURL := c.config.IdpURL
	if idpURL == "" {
		idpURL = defaultIdpURL
	}
	idpURL = strings.TrimSuffix(idpURL, "/")

	data := url.Values{}
	data.Set("token", token)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, idpURL+"/revoke", strings.NewReader(data.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(c.config.ClientID, c.config.ClientSecret)

	resp, err := c.config.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to revoke token, status: %d", resp.StatusCode)
	}
	return nil
}

// LogoutURL returns the URL to redirect the user to log out of the IdP.
func (c *Client) LogoutURL(postLogoutRedirectURI string) string {
	idpURL := c.config.IdpURL
	if idpURL == "" {
		idpURL = defaultIdpURL
	}
	idpURL = strings.TrimSuffix(idpURL, "/")

	u, _ := url.Parse(idpURL + "/logout")
	if postLogoutRedirectURI != "" {
		q := u.Query()
		q.Set("post_logout_redirect_uri", postLogoutRedirectURI)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// VerifyToken decodes and validates the given JWT string.
func (c *Client) VerifyToken(tokenString string) (*Session, error) {
	parsedToken, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		// Enforce RS256 algorithm to prevent algorithm confusion attacks
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("nid: unexpected signing method: %v", token.Header["alg"])
		}

		kid, ok := token.Header["kid"].(string)
		if !ok {
			return nil, errors.New("missing kid in token header")
		}
		return c.jwks.GetKey(kid)
	})
	if err != nil {
		return nil, fmt.Errorf("nid: token validation failed: %w", err)
	}

	if !parsedToken.Valid {
		return nil, ErrInvalidToken
	}

	claims, ok := parsedToken.Claims.(jwt.MapClaims)
	if !ok || !parsedToken.Valid {
		return nil, errors.New("nid: invalid token claims format")
	}

	// 1. Enforce Audience (aud) MUST match ClientID
	auds, err := claims.GetAudience()
	if err != nil {
		return nil, fmt.Errorf("nid: missing or invalid audience: %w", err)
	}
	validAud := false
	for _, a := range auds {
		if a == c.config.ClientID {
			validAud = true
			break
		}
	}
	if !validAud {
		return nil, errors.New("nid: audience mismatch, token is not for this client")
	}

	// 2. Enforce Issuer (iss)
	iss, err := claims.GetIssuer()
	if err != nil {
		return nil, fmt.Errorf("nid: missing or invalid issuer: %w", err)
	}
	idpURL := c.config.IdpURL
	if idpURL == "" {
		idpURL = defaultIdpURL
	}
	if iss != c.config.IdpURL && iss != c.config.IdpURL+"/" {
		return nil, errors.New("nid: issuer mismatch")
	}

	// Extract standard and custom claims
	sub, _ := claims.GetSubject()

	tid := ""
	if v, ok := claims["tid"].(string); ok {
		tid = v
	}

	email := ""
	if v, ok := claims["email"].(string); ok {
		email = v
	}

	// 3. Optional Tenant Enforce
	if c.config.TenantID != "" {
		if tid != c.config.TenantID {
			return nil, errors.New("nid: strict tenant mismatch")
		}
	}

	return &Session{
		Subject:  sub,
		TenantID: tid,
		Email:    email,
		Claims:   claims,
	}, nil
}
