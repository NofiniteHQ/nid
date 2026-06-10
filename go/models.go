package nid

import "github.com/golang-jwt/jwt/v5"

// Session represents the authenticated user's session data extracted from the JWT.
type Session struct {
	Subject  string
	TenantID string
	Email    string
	Claims   jwt.MapClaims
}

// TokenSet represents the tokens returned from the OIDC exchange.
type TokenSet struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresIn    int    `json:"expires_in"`
	TokenType    string `json:"token_type"`
}

// UserInfo represents the standard user profile returned from the IdP.
type UserInfo struct {
	Sub   string `json:"sub"`
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
	Tid   string `json:"tid,omitempty"`
}
