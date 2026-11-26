# Nofinite Identity Go SDK (`github.com/NofiniteHQ/nid/go`)

Official Go OAuth 2.1 and OpenID Connect SDK for **Nofinite Auth**.

## Installation

```bash
go get github.com/NofiniteHQ/nid/go
```

> Inside multi-repo parent workspaces containing a parent `go.work`, run Go commands inside `go/` with `GOWORK=off`.

## Features

- **Defaults:** `DefaultIdpURL = "https://auth.nofinite.com"`, 10-second timeout `http.Client` (never mutates `http.DefaultClient`), bounded 1 MiB response reads, and structured `*nid.OAuthError`.
- **Token Auth Methods:** Defaults to `client_secret_basic` when `ClientSecret` is provided, or `none` for public PKCE clients. Also supports `client_secret_post` and RFC 7523 `private_key_jwt` via `Config.PrivateKey` (`crypto.Signer`) and `Config.KeyID`.
- **RS256 JWKS Verification:** Enforces `RS256`, `iss`, `aud`, `exp`/`nbf` (30s default clock skew), `TenantID`, and cooldown-throttled forced JWKS refresh on unknown rotated `kid`s.
- **Token Type Separation:**
  - `VerifyAccessToken(ctx, token)` (`token_use == "access"`)
  - `VerifyIDToken(ctx, idToken, nid.VerifyIDTokenOptions{Nonce, AccessToken})` (`token_use == "id"`, `nonce`, and SHA-256 `at_hash`)
  - `VerifyLogoutToken(ctx, logoutToken)` (OIDC Back-Channel Logout 1.0; rejects `nonce`, requires `backchannel-logout` event)
  - `VerifyToken(token)` (backward-compatible helper populating `Reg`, `TokenUse`, `TenantID`, `AMR`, `Scopes`, `JTI`)
- **HTTP Middleware (`github.com/NofiniteHQ/nid/go/middleware`):** `RequireAuth`, `OptionalAuth`, `RequireScopes`, `RequireTenant`, `RequireAMR` with generic JSON `401`/`403` errors (no internal error leakage).

## Quick Start

```go
package main

import (
	"log"
	"net/http"
	"os"

	"github.com/NofiniteHQ/nid/go"
	"github.com/NofiniteHQ/nid/go/middleware"
)

func main() {
	client, err := nid.NewClient(nid.Config{
		ClientID:     os.Getenv("NID_CLIENT_ID"),
		ClientSecret: os.Getenv("NID_CLIENT_SECRET"),
		RedirectURI:  "https://app.example.com/auth/callback",
		// IdpURL defaults to nid.DefaultIdpURL ("https://auth.nofinite.com")
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/api/projects",
		middleware.RequireAuth(client)(
			middleware.RequireScopes("read:projects")(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					sess, _ := nid.SessionFromContext(r.Context())
					_, _ = w.Write([]byte("Hello " + sess.Subject))
				}),
			),
		),
	)
}
```
