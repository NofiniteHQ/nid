# Nid (Nofinite Auth SDKs)

Welcome to the **Nid** monorepo! This repository contains the official, enterprise-grade authentication SDKs for integrating [Nofinite](https://nofinite.com) Identity & Access Management into your applications.

## Packages

We currently provide SDKs for the following platforms:

- **[Go SDK](./go)**: A high-performance, concurrent-safe Go client for OIDC flows. Supports custom HTTP clients for enterprise proxies and strict timeouts.
- **[Node.js SDK](./js/packages/node)**: A robust Node.js client and Express middleware with strict JWT algorithm validation and custom fetch timeout support.

## Enterprise Grade Features

Our SDKs are built to standard enterprise-grade requirements:
- **Strict Security**: Enforces `RS256` token validation to prevent algorithm confusion attacks.
- **Resilience**: Configurable timeouts and custom HTTP client support to prevent resource exhaustion and hanging requests.
- **PKCE Support**: Built-in support for Proof Key for Code Exchange (PKCE) out-of-the-box.
- **Tenant Isolation**: Optional strict tenant matching during token validation to prevent cross-tenant data leaks.

## Examples

Check out the `examples` directories in each package to see how to integrate Nofinite into your applications:
- [Go Example Application](./go/examples/main.go)
- [Express.js Example Application](./js/packages/node/examples/express-app.js)

## Development

This workspace is managed by [Nx](https://nx.dev).

### Running Tests

```sh
# Run Go tests
cd go && go test -v ./...

# Run Node.js tests
cd js/packages/node && npx vitest run
```
