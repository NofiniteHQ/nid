package nid

import (
	"errors"
	"fmt"
)

var (
	// ErrNoSession is returned when a session cannot be found in the context.
	ErrNoSession = errors.New("nid: session not found in context")
	// ErrInvalidToken is returned when the JWT signature or claims are invalid.
	ErrInvalidToken = errors.New("nid: invalid token")
	// ErrInvalidConfig is returned when client configuration is incomplete or invalid.
	ErrInvalidConfig = errors.New("nid: invalid configuration")
	// ErrTokenTypeMismatch is returned when a token's token_use claim does not match the expected type.
	ErrTokenTypeMismatch = errors.New("nid: unexpected token_use claim")
	// ErrNonceMismatch is returned when an ID token's nonce claim does not match the expected nonce.
	ErrNonceMismatch = errors.New("nid: nonce mismatch")
	// ErrAtHashMismatch is returned when an ID token's at_hash claim does not match the access token.
	ErrAtHashMismatch = errors.New("nid: at_hash mismatch")
	// ErrTenantMismatch is returned when a token's tid claim does not match the required tenant.
	ErrTenantMismatch = errors.New("nid: strict tenant mismatch")
	// ErrMissingScopes is returned when a session lacks one or more required scopes.
	ErrMissingScopes = errors.New("nid: missing required scopes")
	// ErrMissingAMR is returned when a session lacks required authentication methods.
	ErrMissingAMR = errors.New("nid: missing required authentication method")
)

// OAuthError represents an OAuth 2.1 JSON error returned by Nofinite Auth endpoints.
type OAuthError struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	StatusCode  int    `json:"-"`
}

// Error implements the error interface.
func (e *OAuthError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("nid: oauth error (%d %s): %s", e.StatusCode, e.Code, e.Description)
	}
	if e.Code != "" {
		return fmt.Sprintf("nid: oauth error (%d %s)", e.StatusCode, e.Code)
	}
	return fmt.Sprintf("nid: request failed with status %d", e.StatusCode)
}
