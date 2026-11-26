# Nofinite Identity SDK (`nid`) — Engineering & Security Contract

This repository contains the official **Nofinite Identity** (`nid`) SDKs for **Go** (`go/`) and **JavaScript / TypeScript** (`js/`, published as `@nofinite/nid`).

## 1. Toolchains & Build Environment

- **Go SDK (`go/`):**
  - Target toolchain: **Go 1.26.3**
  - Always run Go commands inside `go/` with `GOWORK=off` when developing inside a multi-repo parent workspace (`GOWORK=off go vet ./...`, `GOWORK=off go test -race -count=1 ./...`, `GOWORK=off go build ./...`).
  - Linter configuration is governed by `.golangci.yml` (`govet`, `errcheck`, `staticcheck`, `ineffassign`, `unused`, `gosec`, `bodyclose`, `gocritic`, `revive`).
- **JS/TS SDK (`js/`):**
  - Target runtime/package manager: **Node.js 22 LTS** (`>=22`), **pnpm 10.24.0** (via Corepack), **TypeScript 5.9.x** (`strict: true`, `isolatedModules: true`, `noUnusedLocals: true`, `noFallthroughCasesInSwitch: true`).
  - Never commit `package-lock.json`, `.env`, compiled `dist/` outputs, or `node_modules/`.
  - Public npm package hygiene: explicit `files` whitelist (`["dist", "README.md", "LICENSE"]`), `publishConfig: { "access": "public", "provenance": true }`, `types`-first conditional `exports`, and zero `workspace:*` or `*.test.*` files in packed tarballs.

## 2. OAuth 2.1 / OIDC Security Invariants

1. **Issuer & Endpoints:** Default identity provider URL is `https://auth.nofinite.com`.
2. **Mandatory PKCE `S256` & CSPRNG:** All authorization requests MUST use PKCE `S256` (`code_challenge_method=S256`) backed by 256-bit cryptographically random `code_verifier`, `state`, and `nonce` values (Go `crypto/rand`, JS Web Crypto `crypto.getRandomValues` / `crypto.subtle.digest`). Never use `Math.random()` or static/hardcoded `state` values.
3. **Token Endpoint Authentication:** Confidential clients default to `client_secret_basic` (HTTP Basic auth). Supported auth methods are `client_secret_basic`, `client_secret_post`, `private_key_jwt` (RFC 7523 short-lived assertion with CSPRNG `jti`), and `none` (public PKCE clients).
4. **Strict JWT Verification (`RS256`-Only):** Verify tokens exclusively with `RS256` via JWKS `kid` lookup (supporting forced cooldown-throttled refresh on key rotation), normalized `iss`, `aud`, `exp`/`nbf`, and explicit `token_use` separation (`"access"` vs `"id"` vs Back-Channel Logout tokens).
5. **Cookie & Secret Hygiene:** Server-side session cookies MUST be authenticated and encrypted (AES-256-GCM AEAD) with `HttpOnly`, `Secure` (over HTTPS), and `SameSite=Lax`. Missing or under-32-byte `NID_SESSION_SECRET` MUST fail fast — never ship fallback secrets or commit `.env` files. Browser clients MUST NOT persist refresh tokens in `localStorage`.
6. **Public Repository Boundary:** Keep all code, type declarations, examples, tests, and documentation strictly free of private internal project names, private infrastructure details, or local developer filesystem paths.

## 3. Git & Release Rules

- Default integration branch is `dev`; feature branches use `feat/`, `fix/`, `chore/`, or `sec/` prefixes with Conventional Commits.
- Local commits are savepoints only; releases require clean CI verification, tarball inspection (`pnpm pack`), and explicit release authorization.
