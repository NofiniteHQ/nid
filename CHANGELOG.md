# Changelog

All notable changes to `NofiniteHQ/nid` (`github.com/NofiniteHQ/nid/go` and `@nofinite/nid`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-11-27

### Added
- **Go SDK (`github.com/NofiniteHQ/nid/go`)**:
  - Canonical `DefaultIdpURL = "https://auth.nofinite.com"`, dedicated 10s `http.Client`, 1 MiB response caps, and typed `*nid.OAuthError` parsing.
  - OAuth 2.1 client authentication supporting `client_secret_basic` (default when `ClientSecret` is set), `client_secret_post`, RFC 7523 `private_key_jwt` (`RS256`/`ES256`), and `none` (public PKCE).
  - Non-breaking `BuildAuthCodeURL(state, opts) (string, error)` alongside `AuthCodeURL(state, opts)`.
  - Strict `RS256` JWKS verification (`VerifyAccessToken`, `VerifyIDToken` with `nonce` + SHA-256 `at_hash`, `VerifyLogoutToken`, and backward-compatible `VerifyToken`), 30s default clock skew, `TenantID` enforcement, and 30s cooldown-throttled forced JWKS refresh on unknown rotated `kid`.
  - Extended `nid.Session` (`Reg`, `TokenUse`, `TenantID`, `AMR`, `Scopes`, `JTI`) and `net/http` middleware (`RequireAuth`, `OptionalAuth`, `RequireScopes`, `RequireTenant`, `RequireAMR`) with non-leaking JSON errors.
- **Unified JS/TS SDK (`@nofinite/nid` v0.1.0)**:
  - Consolidated packages into a single published `@nofinite/nid` module with conditional subpath exports: `.`, `./browser`, `./node`, `./express`, and `./next`.
  - Universal CSPRNG `generatePKCE` (`S256`), `generateState`, `generateNonce`, `computeAtHash`, constant-time comparisons, and Web Crypto / `jose` `createTokenVerifier`.
  - Browser SPA client (`NidBrowserClient`, `InMemoryTokenStore`) keeping tokens in memory and PKCE transactions in TTL-bounded `sessionStorage`.
  - Next.js 16 App Router & Edge integration (`handleAuth` with async `params`, `getAuthSession`, Edge-compatible `createAuthMiddleware`, AES-256-GCM AEAD sealed cookies capped at 3800 B, pluggable `SessionStore`, and fail-fast `NID_SESSION_SECRET` >= 32-byte validation).
- **Documentation & CI**:
  - Added `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `CHANGELOG.md`, and multi-job CI (`.github/workflows/ci.yml`) checking repo secret hygiene, Go (`go vet`, `go build`, `go test -race`, `golangci-lint`, `govulncheck`), and JS (`lint`, `typecheck`, `build`, `vitest`, and clean `pnpm pack` tarball inspection).

### Security
- Removed previously committed example `.env` credentials (`go/examples/basic/.env`) and build artifacts from Git history going forward.
