# Security Policy (`NofiniteHQ/nid`)

## 1. Threat Model & Non-Negotiable Security Controls

`nid` acts as the Relying Party (RP) and Resource Server enforcement boundary for **Nofinite Auth** (`https://auth.nofinite.com`). Every client flow and token verifier is designed against RFC 9700 (OAuth 2.0 Security Best Current Practice):

- **No Implicit or ROPC Flows:** Only Authorization Code + mandatory PKCE (`S256`) and Refresh Token flows are implemented.
- **No `alg: none` or Symmetric Downgrade:** Token verification in both Go (`go/client.go`) and JS (`js/src/core/verify.ts`) enforces an explicit `RS256` signature check backed by the IdP JWKS endpoint.
- **Strict Token Type Confusion Prevention:**
  - API middleware (`RequireAuth` / `OptionalAuth` in Go, `createRequireAuth` in Express, `createAuthMiddleware` in Next.js) accepts only access tokens (`token_use == "access"`). Passing an ID token or Back-Channel Logout token to an API route fails closed.
  - Session creation (`handleAuth` callback and `VerifyIDToken`) accepts only `token_use == "id"`, verifying `nonce` and SHA-256 `at_hash` when an access token is present.
  - Back-Channel Logout (`VerifyLogoutToken` / `verifyLogoutToken`) validates the `events["http://schemas.openid.net/event/backchannel-logout"]` object, requires `sub` or `sid`, and rejects tokens containing a `nonce` claim per OIDC Back-Channel Logout 1.0 Section 2.4.
- **CSRF & Open-Redirect Resistance:**
  - Browser redirects bind `state`, `nonce`, and `code_verifier` via 256-bit CSPRNG values checked in constant time.
  - `@nofinite/nid/next` sanitizes `returnTo` targets via `sanitizeReturnTo()` to allow relative paths only (blocking scheme-relative `//evil.com` or cross-origin redirects) and seals `nid_tx` into a 10-minute `HttpOnly` AEAD cookie.
- **Non-Leaking Resource Server Responses:**
  - `RequireAuth`, `OptionalAuth`, `createRequireAuth`, and `createAuthMiddleware` return generic `"Unauthorized"` / `"Forbidden"` JSON errors (`401`/`403`) with RFC 6750 `WWW-Authenticate` headers and never expose stack traces or raw JWT parsing errors to callers.

## 2. SPA Token Storage Policy (Memory-Only)

- `@nofinite/nid/browser` uses `InMemoryTokenStore` by default so access and refresh tokens live exclusively in JavaScript heap memory.
- Short-lived PKCE authorization transactions (`state`, `nonce`, `codeVerifier`, 10-minute TTL) use ephemeral `sessionStorage` keys and are deleted immediately on callback completion or expiry.
- **Prohibited Pattern:** Refresh tokens MUST NEVER be stored in `localStorage` or readable `document.cookie`. First-party web applications requiring persistent cross-tab sessions SHOULD terminate OAuth callbacks server-side using `@nofinite/nid/next` (`HttpOnly`, `SameSite=Lax`, `Secure` AES-256-GCM cookies).

## 3. Session Secret Custody (`NID_SESSION_SECRET`)

`createSealedCookieCodec` (`@nofinite/nid/next`) enforces fail-fast key custody before sealing or unsealing any cookie:

- `NID_SESSION_SECRET` (or explicit `options.sessionSecret`) MUST be present, non-whitespace, and at least **32 bytes**.
- Known insecure placeholder strings (`secret`, `changeme`, `development`, `nid-dev-secret`, etc.) and low-entropy inputs (`< 4` unique byte values) throw `NidConfigError` synchronously at handler/middleware initialization.
- Never commit `.env` files, private keys, or hardcoded fallback session secrets to source control. Use `.env.example` templates only.

## 4. Reporting a Vulnerability

Please report security issues privately and do not open public GitHub issues for unpatched vulnerabilities.

- **Security Contact:** `security@nofinite.com`
- **Include:** SDK version (`@nofinite/nid` or `github.com/NofiniteHQ/nid/go`), affected subpath/package, reproduction steps, and expected vs. observed behavior.
