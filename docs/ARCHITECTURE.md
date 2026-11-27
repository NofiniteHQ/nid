# Nofinite Identity SDK (`nid`) Architecture

This document describes the architecture, wire protocols, cryptographic defaults, and runtime boundaries of `NofiniteHQ/nid` across its Go module (`github.com/NofiniteHQ/nid/go`) and unified TypeScript/JavaScript package (`@nofinite/nid`).

## 1. Repository Layout & Packages

| Component | Package / Module | Runtime Target | Purpose |
| :--- | :--- | :--- | :--- |
| Go Core SDK | `github.com/NofiniteHQ/nid/go` | Go `1.26.3+` | OAuth 2.1 + PKCE `S256` client, RFC 7523 `private_key_jwt`, RS256 JWKS verifier, Back-Channel Logout verification |
| Go HTTP Middleware | `github.com/NofiniteHQ/nid/go/middleware` | Go `net/http` | `RequireAuth`, `OptionalAuth`, `RequireScopes`, `RequireTenant`, `RequireAMR` |
| Unified JS Core | `@nofinite/nid` (`.`) | Browser, Edge, Node `>=22` | CSPRNG PKCE/state/nonce, SHA-256 `at_hash`, `createTokenVerifier` (`jose`), typed errors & claims |
| Browser SPA SDK | `@nofinite/nid/browser` | Modern Browsers | `NidBrowserClient` redirect/popup flows + memory-only `InMemoryTokenStore` |
| Server Node SDK | `@nofinite/nid/node` | Node.js / Fetch | Confidential/public `NidClient`, discovery, token exchange/refresh/revocation, logout URL builder |
| Express Middleware | `@nofinite/nid/express` | Express `>=4.18.0` | `createRequireAuth`, `requireScopes`, `requireTenant`, `requireAmr` |
| Next.js 16 Integration | `@nofinite/nid/next` | Next.js `>=14` / `16` App Router & Edge | `handleAuth` (async `params`), `getAuthSession`, Edge `createAuthMiddleware`, AES-256-GCM AEAD cookies & `SessionStore` |

## 2. Conditional Subpath Exports (`@nofinite/nid`)

`js/package.json` publishes dual ESM (`.js`), CommonJS (`.cjs`), and TypeScript (`.d.ts`) outputs under strict `types`-first conditional exports:

- `.` -> Universal primitives (`DEFAULT_IDP_URL`, `generatePKCE`, `generateState`, `generateNonce`, `computeAtHash`, `createTokenVerifier`, `NidError` hierarchy)
- `./browser` -> `browser` condition resolved cleanly for SPAs (`NidBrowserClient`, `InMemoryTokenStore`)
- `./node` -> `node` condition for confidential server applications (`NidClient`, `createNidClient`)
- `./express` -> Express route protection middleware (`createRequireAuth`, `requireScopes`, `requireTenant`, `requireAmr`)
- `./next` -> Edge-compatible Web Crypto AEAD codec (`createSealedCookieCodec`), `handleAuth`, `getAuthSession`, and `createAuthMiddleware`

## 3. OAuth 2.1 & OIDC Protocol Guarantees

### 3.1 Canonical Issuer & Transport Defaults
- Both Go (`nid.DefaultIdpURL`) and JS/TS (`DEFAULT_IDP_URL`) default `IdpURL` / `idpUrl` to `https://auth.nofinite.com`.
- Both SDKs construct dedicated HTTP clients with a `10s` default request timeout (`defaultHTTPTimeout` / `DEFAULT_TIMEOUT_MS`) and never mutate global shared HTTP defaults.
- Go SDK caps HTTP JSON and JWKS responses at `1 MiB` (`maxResponseBodyBytes` / `maxJWKSResponseSize`).

### 3.2 PKCE `S256`, CSPRNG `state` & `nonce`
- PKCE helpers (`GeneratePKCE` / `generatePKCE`) generate 256-bit (32 random bytes, unpadded `base64url`) `code_verifier` values and derive `code_challenge = BASE64URL(SHA256(verifier))` with `code_challenge_method=S256`.
- `GenerateState` / `generateState` and `GenerateNonce` / `generateNonce` produce 256-bit CSPRNG opaque strings.
- Authorization URL builders (`BuildAuthCodeURL` / `AuthCodeURL` in Go and `getAuthUrl` in Node) enforce non-empty `state` and default scopes to `openid profile email`.

### 3.3 Token Endpoint Authentication Methods (`/token` & `/revoke`)
- **Default for confidential clients** (when `ClientSecret` / `clientSecret` is configured and `TokenAuthMethod` / `tokenAuthMethod` is omitted): `client_secret_basic` (RFC 6749 HTTP Basic header).
- **Default for public PKCE clients** (no secret provided): `none`.
- **Supported alternatives:** `client_secret_post` (form body credentials) and RFC 7523 `private_key_jwt` (`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`, signed with `RS256` or `ES256`, optional `kid`).

### 3.4 RS256 JWKS Verification, Key Rotation & Claim Contracts
Both Go (`internal/jwks/jwks.go`) and JS (`src/core/verify.ts`) enforce:
- Algorithm allowlist restricted strictly to **`RS256`**.
- Issuer (`iss`) matching the normalized `idpUrl` and audience (`aud`) matching `clientId`.
- Expiration (`exp`) and not-before (`nbf`) validation with a `30s` default clock tolerance.
- Cooldown-throttled forced JWKS refresh on unknown `kid` (`30s` cooldown in Go `Fetcher`, `1h` cache TTL) to support zero-downtime RSA signing key rotation without thundering-herd requests.
- **Typed Claim Contract:**
  - `token_use`: Strictly separated into `"access"` (`VerifyAccessToken` / `verifyAccessToken`) vs. `"id"` (`VerifyIDToken` / `verifyIDToken`). Back-Channel Logout 1.0 tokens (`VerifyLogoutToken` / `verifyLogoutToken`) require `"http://schemas.openid.net/event/backchannel-logout"` inside `events` and reject any token containing `nonce`.
  - `at_hash`: When `VerifyIDToken` receives an `AccessToken`, left half of `SHA-256(access_token)` is verified in constant time (`crypto/subtle` / `constantTimeEqual`).
  - `nonce`: When provided in `VerifyIDTokenOptions`, validated in constant time against the ID token's `nonce` claim.
  - `reg`: Home data residency region claim (`"in"`, `"eu"`, `"us"`, `"apac"`).
  - `amr`: Authentication Methods References array (e.g., `["pwd", "totp", "mfa"]` or `["hwk", "mfa"]`).
  - `scp` (plus space-delimited `scope` fallback): OAuth scopes array.
  - `tid`: Organization / workspace tenant ID (strictly checked when `TenantID` / `tenantId` is configured or enforced via `RequireTenant` / `requireTenant`).

## 4. Next.js 16 BFF Cookies & Edge Middleware (`@nofinite/nid/next`)

1. **AES-256-GCM Sealed Cookies (`createSealedCookieCodec`):**
   - Built solely on standard Web Crypto (`crypto.subtle` + `crypto.getRandomValues`) so `createAuthMiddleware`, `handleAuth`, and `getAuthSession` execute identically in both Node.js App Router runtimes and Next.js Edge Middleware.
   - Derives a 256-bit key via SHA-256 from `NID_SESSION_SECRET` (minimum 32 bytes; weak/placeholder secrets fail fast with `NidConfigError`).
   - Seals JSON payloads with fresh 96-bit IVs (`base64url(iv || ciphertext+tag)`) into compact `HttpOnly`, `SameSite=Lax` cookies capped at `3800` encoded bytes (`MAX_SEALED_COOKIE_BYTES`) to respect the `4 KiB` browser cookie limit.
2. **Pluggable `SessionStore`:**
   - When sessions exceed compact cookie budgets or require instant server-side revocation, configuring `SessionStore` stores only `{ sid, expiresAt }` inside the sealed cookie while keeping full tokens on the server.
3. **Async Route Params (`Next.js 15/16`):**
   - `handleAuth` natively awaits `context.params` whether synchronous (`{ auth }`) or Promise-wrapped (`Promise<{ auth }>`) across `/api/auth/login`, `/api/auth/callback`, `/api/auth/logout`, and `/api/auth/session`.
