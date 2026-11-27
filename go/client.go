package nid

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/NofiniteHQ/nid/go/internal/jwks"
	"github.com/golang-jwt/jwt/v5"
)

const (
	defaultHTTPTimeout    = 10 * time.Second
	defaultClockSkew      = 30 * time.Second
	maxResponseBodyBytes  = 1 << 20 // 1 MiB
	backchannelLogoutURI  = "http://schemas.openid.net/event/backchannel-logout"
	jwtBearerAssertionTyp = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// Client is the core Nofinite Auth OAuth 2.1 / OIDC client.
type Client struct {
	config     Config
	idpURL     string
	authMethod TokenAuthMethod
	httpClient *http.Client
	leeway     time.Duration
	jwks       *jwks.Fetcher
}

// NewClient initializes and validates a new Nofinite Auth client.
func NewClient(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, fmt.Errorf("%w: ClientID is required", ErrInvalidConfig)
	}

	rawIdpURL := strings.TrimSpace(cfg.IdpURL)
	if rawIdpURL == "" {
		rawIdpURL = DefaultIdpURL
	}
	parsedURL, err := url.Parse(rawIdpURL)
	if err != nil || (parsedURL.Scheme != "https" && parsedURL.Scheme != "http") || parsedURL.Host == "" {
		return nil, fmt.Errorf("%w: invalid IdpURL %q", ErrInvalidConfig, rawIdpURL)
	}
	normalizedIdpURL := strings.TrimRight(rawIdpURL, "/")
	cfg.IdpURL = normalizedIdpURL

	authMethod := cfg.TokenAuthMethod
	if authMethod == "" {
		if cfg.ClientSecret != "" {
			authMethod = TokenAuthMethodBasic
		} else {
			authMethod = TokenAuthMethodNone
		}
	}

	switch authMethod {
	case TokenAuthMethodBasic, TokenAuthMethodPost:
		if cfg.ClientSecret == "" {
			return nil, fmt.Errorf("%w: ClientSecret is required for %s", ErrInvalidConfig, authMethod)
		}
	case TokenAuthMethodPrivateKeyJWT:
		if cfg.PrivateKey == nil {
			return nil, fmt.Errorf("%w: PrivateKey is required for %s", ErrInvalidConfig, authMethod)
		}
		if cfg.ClientAssertionAlg == "" {
			cfg.ClientAssertionAlg = jwt.SigningMethodRS256.Alg()
		}
		if cfg.ClientAssertionAlg != jwt.SigningMethodRS256.Alg() && cfg.ClientAssertionAlg != jwt.SigningMethodES256.Alg() {
			return nil, fmt.Errorf("%w: unsupported ClientAssertionAlg %q", ErrInvalidConfig, cfg.ClientAssertionAlg)
		}
	case TokenAuthMethodNone:
	default:
		return nil, fmt.Errorf("%w: unsupported TokenAuthMethod %q", ErrInvalidConfig, authMethod)
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}

	leeway := cfg.AllowedClockSkew
	if leeway <= 0 {
		leeway = defaultClockSkew
	}

	return &Client{
		config:     cfg,
		idpURL:     normalizedIdpURL,
		authMethod: authMethod,
		httpClient: httpClient,
		leeway:     leeway,
		jwks:       jwks.NewFetcher(normalizedIdpURL+"/.well-known/jwks.json", httpClient),
	}, nil
}

// IdpURL returns the normalized issuer base URL configured for this client.
func (c *Client) IdpURL() string {
	return c.idpURL
}

// BuildAuthCodeURL constructs and validates the OAuth 2.1 authorization URL.
func (c *Client) BuildAuthCodeURL(state string, opts AuthCodeOptions) (string, error) {
	resolvedState := state
	if resolvedState == "" {
		resolvedState = opts.State
	}
	if resolvedState == "" {
		return "", fmt.Errorf("%w: non-empty state is required", ErrInvalidConfig)
	}

	u, err := url.Parse(c.idpURL + "/authorize")
	if err != nil {
		return "", err
	}

	q := u.Query()
	q.Set("client_id", c.config.ClientID)
	q.Set("response_type", "code")
	if c.config.RedirectURI != "" {
		q.Set("redirect_uri", c.config.RedirectURI)
	}
	q.Set("state", resolvedState)

	if opts.Nonce != "" {
		q.Set("nonce", opts.Nonce)
	}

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

	for k, v := range opts.ExtraParams {
		if k != "" && v != "" {
			q.Set(k, v)
		}
	}

	u.RawQuery = q.Encode()
	return u.String(), nil
}

// AuthCodeURL returns the authorization URL to redirect users to the IdP.
// For explicit validation errors (such as missing state), prefer BuildAuthCodeURL.
func (c *Client) AuthCodeURL(state string, opts AuthCodeOptions) string {
	rawURL, err := c.BuildAuthCodeURL(state, opts)
	if err != nil {
		return ""
	}
	return rawURL
}

// ExchangeCode exchanges an authorization code and PKCE code_verifier for tokens.
func (c *Client) ExchangeCode(ctx context.Context, code, codeVerifier string) (*TokenSet, error) {
	if code == "" {
		return nil, fmt.Errorf("%w: code is required", ErrInvalidConfig)
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	if c.config.RedirectURI != "" {
		form.Set("redirect_uri", c.config.RedirectURI)
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}

	var ts TokenSet
	if err := c.postAuthenticatedForm(ctx, "/token", form, &ts); err != nil {
		return nil, err
	}
	return &ts, nil
}

// ExchangeRefreshToken exchanges a refresh token for a rotated TokenSet.
func (c *Client) ExchangeRefreshToken(ctx context.Context, refreshToken string) (*TokenSet, error) {
	if refreshToken == "" {
		return nil, fmt.Errorf("%w: refreshToken is required", ErrInvalidConfig)
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)

	var ts TokenSet
	if err := c.postAuthenticatedForm(ctx, "/token", form, &ts); err != nil {
		return nil, err
	}
	return &ts, nil
}

// RevokeToken invalidates an access or refresh token at the RFC 7009 /revoke endpoint.
func (c *Client) RevokeToken(ctx context.Context, token string) error {
	if token == "" {
		return fmt.Errorf("%w: token is required", ErrInvalidConfig)
	}

	form := url.Values{}
	form.Set("token", token)
	return c.postAuthenticatedForm(ctx, "/revoke", form, nil)
}

// GetUserInfo fetches the authenticated user's profile from /userinfo.
func (c *Client) GetUserInfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.idpURL+"/userinfo", http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	body, err := c.doJSONRequest(req)
	if err != nil {
		return nil, err
	}

	var ui UserInfo
	if err := json.Unmarshal(body, &ui); err != nil {
		return nil, err
	}
	return &ui, nil
}

// Discover fetches the IdP OpenID Connect discovery metadata document.
func (c *Client) Discover(ctx context.Context) (*OIDCMetadata, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.idpURL+"/.well-known/openid-configuration", http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	body, err := c.doJSONRequest(req)
	if err != nil {
		return nil, err
	}

	var meta OIDCMetadata
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

// LogoutURL returns the IdP end-session URL with an optional post_logout_redirect_uri.
func (c *Client) LogoutURL(postLogoutRedirectURI string) string {
	return c.BuildLogoutURL(LogoutOptions{
		PostLogoutRedirectURI: postLogoutRedirectURI,
	})
}

// BuildLogoutURL constructs the IdP end-session URL with optional hint, redirect URI, and state.
func (c *Client) BuildLogoutURL(opts LogoutOptions) string {
	u, err := url.Parse(c.idpURL + "/logout")
	if err != nil {
		return ""
	}
	q := u.Query()
	if opts.IDTokenHint != "" {
		q.Set("id_token_hint", opts.IDTokenHint)
	}
	if opts.PostLogoutRedirectURI != "" {
		q.Set("post_logout_redirect_uri", opts.PostLogoutRedirectURI)
	}
	if opts.State != "" {
		q.Set("state", opts.State)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// VerifyToken validates an RS256 JWT signature, issuer, audience, expiration, and optional tenant.
// For strict token_use separation, prefer VerifyAccessToken or VerifyIDToken.
func (c *Client) VerifyToken(tokenString string) (*Session, error) {
	return c.VerifyTokenWithContext(context.Background(), tokenString)
}

// VerifyTokenWithContext validates an RS256 JWT using ctx for any JWKS network refresh.
func (c *Client) VerifyTokenWithContext(ctx context.Context, tokenString string) (*Session, error) {
	claims, err := c.verifyJWT(ctx, tokenString, true)
	if err != nil {
		return nil, err
	}
	return c.sessionFromClaims(claims)
}

// VerifyAccessToken validates an RS256 JWT and requires token_use == "access".
func (c *Client) VerifyAccessToken(ctx context.Context, tokenString string) (*Session, error) {
	session, err := c.VerifyTokenWithContext(ctx, tokenString)
	if err != nil {
		return nil, err
	}
	if session.TokenUse != "access" {
		return nil, fmt.Errorf("%w: expected access token, got %q", ErrTokenTypeMismatch, session.TokenUse)
	}
	return session, nil
}

// VerifyIDToken validates an RS256 ID token, requiring token_use == "id" plus optional nonce and at_hash checks.
func (c *Client) VerifyIDToken(ctx context.Context, idToken string, opts VerifyIDTokenOptions) (*Session, error) {
	session, err := c.VerifyTokenWithContext(ctx, idToken)
	if err != nil {
		return nil, err
	}
	if session.TokenUse != "id" {
		return nil, fmt.Errorf("%w: expected id token, got %q", ErrTokenTypeMismatch, session.TokenUse)
	}

	if opts.Nonce != "" {
		tokenNonce := stringClaim(session.Claims, "nonce")
		if tokenNonce == "" || subtle.ConstantTimeCompare([]byte(tokenNonce), []byte(opts.Nonce)) != 1 {
			return nil, ErrNonceMismatch
		}
	}

	if opts.AccessToken != "" {
		tokenAtHash := stringClaim(session.Claims, "at_hash")
		expectedAtHash := computeAtHash(opts.AccessToken)
		if tokenAtHash == "" || subtle.ConstantTimeCompare([]byte(tokenAtHash), []byte(expectedAtHash)) != 1 {
			return nil, ErrAtHashMismatch
		}
	}

	return session, nil
}

// VerifyLogoutToken validates an OIDC Back-Channel Logout 1.0 logout_token.
func (c *Client) VerifyLogoutToken(ctx context.Context, logoutToken string) (*LogoutClaims, error) {
	claims, err := c.verifyJWT(ctx, logoutToken, false)
	if err != nil {
		return nil, err
	}

	if _, hasNonce := claims["nonce"]; hasNonce {
		return nil, fmt.Errorf("%w: logout token must not contain nonce claim", ErrInvalidToken)
	}

	eventsRaw, ok := claims["events"]
	if !ok {
		return nil, fmt.Errorf("%w: logout token missing events claim", ErrInvalidToken)
	}
	events, ok := eventsRaw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: logout token events claim must be an object", ErrInvalidToken)
	}
	if _, hasEvent := events[backchannelLogoutURI]; !hasEvent {
		return nil, fmt.Errorf("%w: logout token missing backchannel-logout event", ErrInvalidToken)
	}

	jti := stringClaim(claims, "jti")
	if jti == "" {
		return nil, fmt.Errorf("%w: logout token missing jti", ErrInvalidToken)
	}

	sub, err := claims.GetSubject()
	if err != nil {
		sub = ""
	}
	sid := stringClaim(claims, "sid")
	if sub == "" && sid == "" {
		return nil, fmt.Errorf("%w: logout token requires sub or sid", ErrInvalidToken)
	}

	iss, err := claims.GetIssuer()
	if err != nil {
		iss = ""
	}
	auds, err := claims.GetAudience()
	if err != nil {
		auds = nil
	}
	var issuedAt time.Time
	if iat, err := claims.GetIssuedAt(); err == nil && iat != nil {
		issuedAt = iat.Time
	}

	return &LogoutClaims{
		Issuer:    iss,
		Subject:   sub,
		Audience:  []string(auds),
		SessionID: sid,
		JTI:       jti,
		IssuedAt:  issuedAt,
		Events:    events,
		Claims:    claims,
	}, nil
}

func (c *Client) verifyJWT(ctx context.Context, tokenString string, requireExp bool) (jwt.MapClaims, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(tokenString) == "" {
		return nil, ErrInvalidToken
	}

	parserOpts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithLeeway(c.leeway),
	}
	if requireExp {
		parserOpts = append(parserOpts, jwt.WithExpirationRequired())
	}

	parsedToken, err := jwt.Parse(tokenString, func(token *jwt.Token) (any, error) {
		if token.Method.Alg() != jwt.SigningMethodRS256.Alg() {
			return nil, fmt.Errorf("%w: unexpected signing method %v", ErrInvalidToken, token.Header["alg"])
		}
		kid, ok := token.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, fmt.Errorf("%w: missing kid in token header", ErrInvalidToken)
		}
		return c.jwks.GetKey(ctx, kid)
	}, parserOpts...)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if !parsedToken.Valid {
		return nil, ErrInvalidToken
	}

	claims, ok := parsedToken.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("%w: invalid claims format", ErrInvalidToken)
	}

	auds, err := claims.GetAudience()
	if err != nil || !containsString(auds, c.config.ClientID) {
		return nil, fmt.Errorf("%w: audience mismatch", ErrInvalidToken)
	}

	iss, err := claims.GetIssuer()
	if err != nil || (iss != c.idpURL && iss != c.idpURL+"/") {
		return nil, fmt.Errorf("%w: issuer mismatch", ErrInvalidToken)
	}

	return claims, nil
}

func (c *Client) sessionFromClaims(claims jwt.MapClaims) (*Session, error) {
	sub, err := claims.GetSubject()
	if err != nil {
		sub = ""
	}
	tid := stringClaim(claims, "tid")
	if c.config.TenantID != "" && tid != c.config.TenantID {
		return nil, ErrTenantMismatch
	}

	emailVerified, ok := claims["email_verified"].(bool)
	if !ok {
		emailVerified = false
	}

	return &Session{
		Subject:       sub,
		TenantID:      tid,
		Email:         stringClaim(claims, "email"),
		EmailVerified: emailVerified,
		Name:          stringClaim(claims, "name"),
		TokenUse:      stringClaim(claims, "token_use"),
		Reg:           stringClaim(claims, "reg"),
		AMR:           stringSliceClaim(claims, "amr"),
		Scopes:        extractScopes(claims),
		JTI:           stringClaim(claims, "jti"),
		Claims:        claims,
	}, nil
}

func (c *Client) postAuthenticatedForm(ctx context.Context, path string, form url.Values, out any) error {
	if ctx == nil {
		ctx = context.Background()
	}

	endpointURL := c.idpURL + path
	var basicUser, basicPass string
	useBasic := false

	switch c.authMethod {
	case TokenAuthMethodBasic:
		basicUser = c.config.ClientID
		basicPass = c.config.ClientSecret
		useBasic = true
	case TokenAuthMethodPost:
		form.Set("client_id", c.config.ClientID)
		form.Set("client_secret", c.config.ClientSecret)
	case TokenAuthMethodPrivateKeyJWT:
		assertion, err := c.buildClientAssertion(endpointURL)
		if err != nil {
			return err
		}
		form.Set("client_id", c.config.ClientID)
		form.Set("client_assertion_type", jwtBearerAssertionTyp)
		form.Set("client_assertion", assertion)
	case TokenAuthMethodNone:
		form.Set("client_id", c.config.ClientID)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if useBasic {
		req.SetBasicAuth(basicUser, basicPass)
	}

	body, err := c.doJSONRequest(req)
	if err != nil {
		return err
	}
	if out == nil || len(body) == 0 {
		return nil
	}
	return json.Unmarshal(body, out)
}

func (c *Client) doJSONRequest(req *http.Request) ([]byte, error) {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer closeRespBody(resp.Body)

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return nil, err
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		oauthErr := &OAuthError{StatusCode: resp.StatusCode}
		if json.Unmarshal(body, oauthErr) == nil && (oauthErr.Code != "" || oauthErr.Description != "") {
			return nil, oauthErr
		}
		return nil, oauthErr
	}
	return body, nil
}

func (c *Client) buildClientAssertion(audience string) (string, error) {
	jti, err := randomBase64URL(16)
	if err != nil {
		return "", err
	}

	now := time.Now()
	method := jwt.GetSigningMethod(c.config.ClientAssertionAlg)
	if method == nil {
		return "", fmt.Errorf("%w: unknown signing method %q", ErrInvalidConfig, c.config.ClientAssertionAlg)
	}

	token := jwt.NewWithClaims(method, jwt.MapClaims{
		"iss": c.config.ClientID,
		"sub": c.config.ClientID,
		"aud": audience,
		"iat": now.Unix(),
		"exp": now.Add(2 * time.Minute).Unix(),
		"jti": jti,
	})
	if c.config.KeyID != "" {
		token.Header["kid"] = c.config.KeyID
	}

	return token.SignedString(c.config.PrivateKey)
}

func computeAtHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func stringClaim(claims jwt.MapClaims, key string) string {
	val, ok := claims[key].(string)
	if !ok {
		return ""
	}
	return val
}

func stringSliceClaim(claims jwt.MapClaims, key string) []string {
	raw, exists := claims[key]
	if !exists || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case []string:
		out := make([]string, len(v))
		copy(out, v)
		return out
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return strings.Fields(v)
	default:
		return nil
	}
}

func extractScopes(claims jwt.MapClaims) []string {
	if scp := stringSliceClaim(claims, "scp"); len(scp) > 0 {
		return scp
	}
	return stringSliceClaim(claims, "scope")
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func closeRespBody(c io.Closer) {
	if err := c.Close(); err != nil {
		return
	}
}
