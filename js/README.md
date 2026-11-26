# `@nofinite/nid`

Unified TypeScript and JavaScript SDK for **Nofinite Auth** (OAuth 2.1 + PKCE `S256` + OIDC), powered by Web Crypto and `jose`.

## Installation

```bash
pnpm add @nofinite/nid
```

Requires **Node.js >= 22** for server environments. Optional peer dependencies: `express >= 4.18.0`, `next >= 14.0.0`.

## Subpath Exports

| Import | Runtime | Purpose |
| :--- | :--- | :--- |
| `@nofinite/nid` | Universal (Node, Edge, Browser) | CSPRNG `generatePKCE` (`S256`), `generateState`, `generateNonce`, `computeAtHash`, `createTokenVerifier`, typed errors and claims |
| `@nofinite/nid/browser` | Browser SPA | `NidBrowserClient` (`loginWithRedirect`, `handleRedirectCallback`, `loginWithPopup`), `InMemoryTokenStore` (never stores refresh tokens in `localStorage`) |
| `@nofinite/nid/node` | Node.js / Fetch | `NidClient` / `createNidClient` with `client_secret_basic` (default), `client_secret_post`, `private_key_jwt`, `none`, `discover`, `revokeToken`, token verifiers |
| `@nofinite/nid/express` | Express (`>=4.18`) | `createRequireAuth`, `requireScopes`, `requireTenant`, `requireAmr` |
| `@nofinite/nid/next` | Next.js 16 App Router & Edge | `handleAuth` (async `params`), `getAuthSession`, Edge-compatible `createAuthMiddleware`, AES-256-GCM `createSealedCookieCodec`, pluggable `SessionStore` |

## Security Requirements

- **Issuer Default:** All clients default `idpUrl` to `https://auth.nofinite.com`.
- **Client Authentication:** Confidential `NidClient` instances default to `client_secret_basic`. Public PKCE clients omit `clientSecret` and use `none`.
- **Next.js Session Secret (`NID_SESSION_SECRET`):** You MUST configure a cryptographically random secret of at least 32 bytes for `handleAuth`, `getAuthSession`, and `createAuthMiddleware`. Missing, short, or placeholder secrets throw `NidConfigError` immediately at startup.
- **Browser Tokens:** Browser flows keep tokens in memory (`InMemoryTokenStore`) and short-lived PKCE transactions in `sessionStorage` only. First-party web apps should prefer `@nofinite/nid/next` HTTP-only encrypted BFF cookies over browser-resident tokens.
