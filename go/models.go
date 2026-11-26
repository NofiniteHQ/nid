package nid

import (
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Session represents verified identity claims extracted from an access or ID token.
type Session struct {
	Subject       string
	TenantID      string
	Email         string
	EmailVerified bool
	Name          string
	TokenUse      string
	Reg           string
	AMR           []string
	Scopes        []string
	JTI           string
	Claims        jwt.MapClaims
}

// TokenSet represents the tokens returned from an OAuth 2.1 /token exchange.
type TokenSet struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresIn    int    `json:"expires_in"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope,omitempty"`
}

// UserInfo represents the standard user profile returned from the /userinfo endpoint.
type UserInfo struct {
	Sub               string `json:"sub"`
	Name              string `json:"name,omitempty"`
	GivenName         string `json:"given_name,omitempty"`
	FamilyName        string `json:"family_name,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
	Picture           string `json:"picture,omitempty"`
	Email             string `json:"email,omitempty"`
	EmailVerified     bool   `json:"email_verified,omitempty"`
	Tid               string `json:"tid,omitempty"`
}

// OIDCMetadata represents OpenID Connect Discovery metadata returned by /.well-known/openid-configuration.
type OIDCMetadata struct {
	Issuer                             string   `json:"issuer"`
	AuthorizationEndpoint              string   `json:"authorization_endpoint"`
	TokenEndpoint                      string   `json:"token_endpoint"`
	RevocationEndpoint                 string   `json:"revocation_endpoint,omitempty"`
	JWKSURI                            string   `json:"jwks_uri"`
	UserinfoEndpoint                   string   `json:"userinfo_endpoint,omitempty"`
	ResponseTypesSupported             []string `json:"response_types_supported,omitempty"`
	SubjectTypesSupported              []string `json:"subject_types_supported,omitempty"`
	IDTokenSigningAlgValuesSupported   []string `json:"id_token_signing_alg_values_supported,omitempty"`
	TokenEndpointAuthMethodsSupported  []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	ScopesSupported                    []string `json:"scopes_supported,omitempty"`
	CodeChallengeMethodsSupported      []string `json:"code_challenge_methods_supported,omitempty"`
	BackchannelLogoutSupported         bool     `json:"backchannel_logout_supported,omitempty"`
	BackchannelLogoutSessionSupported  bool     `json:"backchannel_logout_session_supported,omitempty"`
}

// LogoutClaims represents verified claims from an OIDC Back-Channel Logout 1.0 logout_token.
type LogoutClaims struct {
	Issuer    string
	Subject   string
	Audience  []string
	SessionID string
	JTI       string
	IssuedAt  time.Time
	Events    map[string]any
	Claims    jwt.MapClaims
}
