package nid

import (
	"crypto"
	"net/http"
	"time"
)

// DefaultIdpURL is the canonical production Nofinite Auth issuer base URL.
const DefaultIdpURL = "https://auth.nofinite.com"

// TokenAuthMethod defines how the client authenticates at the OAuth 2.1 token
// and revocation endpoints.
type TokenAuthMethod string

const (
	// TokenAuthMethodBasic sends client credentials via HTTP Basic Auth.
	// This is the default for confidential clients with a ClientSecret.
	TokenAuthMethodBasic TokenAuthMethod = "client_secret_basic"
	// TokenAuthMethodPost sends client_id and client_secret in the POST form body.
	TokenAuthMethodPost TokenAuthMethod = "client_secret_post"
	// TokenAuthMethodPrivateKeyJWT authenticates using a signed RFC 7523 JWT assertion.
	TokenAuthMethodPrivateKeyJWT TokenAuthMethod = "private_key_jwt"
	// TokenAuthMethodNone authenticates public PKCE clients with client_id only.
	TokenAuthMethodNone TokenAuthMethod = "none"
)

// Config configures the Nofinite Identity Go SDK client.
type Config struct {
	ClientID     string
	ClientSecret string
	RedirectURI  string
	// TenantID optionally enforces a strict workspace/tenant match during token verification.
	TenantID string
	// IdpURL overrides the issuer base URL (defaults to DefaultIdpURL).
	IdpURL string
	// TokenAuthMethod configures client authentication at /token and /revoke.
	// Defaults to TokenAuthMethodBasic when ClientSecret is set, or TokenAuthMethodNone otherwise.
	TokenAuthMethod TokenAuthMethod
	// PrivateKey signs client assertions when TokenAuthMethod is TokenAuthMethodPrivateKeyJWT.
	PrivateKey crypto.Signer
	// KeyID sets the optional kid JOSE header on private_key_jwt client assertions.
	KeyID string
	// ClientAssertionAlg specifies the signing algorithm for private_key_jwt (defaults to "RS256"; supports "RS256" and "ES256").
	ClientAssertionAlg string
	// AllowedClockSkew sets the JWT exp/nbf leeway (defaults to 30 seconds).
	AllowedClockSkew time.Duration
	// HTTPClient overrides the HTTP client (defaults to a 10-second timeout client).
	HTTPClient *http.Client
}

// AuthCodeOptions configures optional parameters on the authorization URL.
type AuthCodeOptions struct {
	Scopes              []string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	ExtraParams         map[string]string
}

// VerifyIDTokenOptions configures additional OIDC ID token checks.
type VerifyIDTokenOptions struct {
	// Nonce, when non-empty, must match the ID token's nonce claim.
	Nonce string
	// AccessToken, when non-empty, validates the ID token's at_hash claim using SHA-256.
	AccessToken string
}

// LogoutOptions configures parameters for the IdP end-session URL.
type LogoutOptions struct {
	IDTokenHint           string
	PostLogoutRedirectURI string
	State                 string
}
