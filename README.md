# Nid (Nofinite Auth SDKs)

Welcome to the **Nid** monorepo! This repository (`https://github.com/NofiniteHQ/nid`) contains the official, enterprise-grade authentication SDKs for integrating [Nofinite](https://nofinite.com) Identity & Access Management into your applications.

## Packages

We currently provide SDKs natively supporting the following ecosystems. All code is housed within this single monorepo:

- **[Go SDK](./go)**: A high-performance, concurrent-safe Go client for OIDC flows. Supports custom HTTP clients for enterprise proxies and strict timeouts.
- **[Node.js SDK](./js/packages/node)**: A robust Node.js client and Express middleware with strict JWT algorithm validation and custom fetch timeout support.
- **[JS SDK](./js/packages/browser)**: A universal JS/TS client tailored for modern web applications and SPAs, featuring a secure pop-up based flow.
- **[Next.js SDK](./js/packages/next)**: Specialized utilities tailored specifically for the Next.js App Router, bridging Server Components and Route Handlers.

## Enterprise Grade Features

Our SDKs are built to standard enterprise-grade requirements:
- **Strict Security**: Enforces `RS256` token validation to prevent algorithm confusion attacks.
- **Resilience**: Configurable timeouts and custom HTTP client/fetch support to prevent resource exhaustion and hanging requests.
- **PKCE Support**: Built-in support for Proof Key for Code Exchange (PKCE) out-of-the-box.
- **Developer Experience**: Fully-typed interfaces, comprehensive JSDoc/Godoc comments, and unified naming conventions (`NidClient`, `NidJS`).

## Documentation

Full, in-depth documentation for each SDK is hosted on our OSS site. You can explore function parameters, usage methods, and architecture breakdowns there.

## Examples

Check out the `examples` directories in each package to see how to integrate Nofinite into your applications:
- [Go Example Application](./go/examples/main.go)
- [Express.js Example Application](./js/packages/node/examples/express-app.js)
- [Browser SPA Example Application](./js/packages/browser/examples/basic.html)
- [Next.js App Router Example](./js/packages/next/examples/next-app/app/page.tsx)

## Development

This workspace is managed as a standard monorepo. 

### Running Tests

```sh
# Run Go tests
cd go && go test -v ./...

# Run Node.js tests
cd js/packages/node && npx vitest run
```
