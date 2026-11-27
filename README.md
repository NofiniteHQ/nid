# Nofinite Identity SDK (`nid`)

Official OAuth 2.1 and OpenID Connect SDKs for integrating **Nofinite Auth** (`https://auth.nofinite.com`) into Go services and JavaScript / TypeScript applications.

## Repository Structure & Documentation

- [`go/`](./go/README.md) — **Go SDK** (`github.com/NofiniteHQ/nid/go`, Go `1.26.3`): OAuth 2.1 PKCE `S256` flows, `client_secret_basic` / `client_secret_post` / `private_key_jwt` / `none` client auth, RS256 JWKS verification with cooldown-throttled key rotation refresh, strict `token_use` separation (`VerifyAccessToken`, `VerifyIDToken`, `VerifyLogoutToken`), and `net/http` service middleware (`RequireAuth`, `OptionalAuth`, `RequireScopes`, `RequireTenant`, `RequireAMR`).
- [`js/`](./js/README.md) — **Unified TypeScript / JavaScript SDK** (`@nofinite/nid` `v0.1.0`, Node `>=22`): conditional subpath exports for universal core (`.`), browser (`./browser`), Node (`./node`), Express (`./express`), and Next.js 16 App Router & Edge Runtime (`./next`) with AES-256-GCM AEAD cookies and Web Crypto + `jose` RS256 verification.
- [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) — Conditional exports, OAuth 2.1/PKCE `S256` flows, JWKS rotation, claim contracts, and Next.js 16 AEAD cookies + `SessionStore` architecture.
- [`docs/SECURITY.md`](./docs/SECURITY.md) — Threat model, SPA memory-only token policy, `NID_SESSION_SECRET` fail-fast requirements, and vulnerability disclosure.
- [`CHANGELOG.md`](./CHANGELOG.md) — Release history and Stage 0 hardening notes.

## Security Defaults

- **Canonical Issuer:** Defaults to `https://auth.nofinite.com`.
- **PKCE `S256` & CSPRNG:** Mandatory PKCE `S256` plus 256-bit CSPRNG `state` and `nonce`.
- **Token Endpoint Authentication:** Confidential clients default to `client_secret_basic`; public clients default to `none`.
- **Strict Token Validation:** `RS256`-only JWKS verification with `token_use` separation (`"access"` vs `"id"` vs Back-Channel Logout 1.0 tokens).
- **Session Secret Fail-Fast:** Server session sealing requires a cryptographically strong `NID_SESSION_SECRET` (`>= 32` bytes). Never commit `.env` files or fallback secrets.

## Local Development

```bash
# Go SDK (use GOWORK=off inside umbrella parent workspaces)
cd go && GOWORK=off go vet ./... && GOWORK=off go test -race -count=1 ./...

# JS/TS SDK
cd js && pnpm install && pnpm run lint && pnpm run typecheck && pnpm run build && pnpm test
```
