package nid

import "net/http"

// Config represents the configuration for the Nofinite client.
type Config struct {
	ClientID     string
	ClientSecret string
	RedirectURI  string
	// Optional: enforce a strict tenant requirement globally
	TenantID string
	// Optional: Override the IdP URL for testing. Defaults to https://nofinite.com
	IdpURL string
	// Optional: A custom HTTP client for network requests (useful for setting timeouts/proxies).
	HTTPClient *http.Client
}

// AuthCodeOptions allows overriding specific params during the auth flow.
type AuthCodeOptions struct {
	Scopes              []string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
}
