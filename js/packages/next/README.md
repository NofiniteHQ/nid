# @nofinite/nid-nextjs

The official Next.js SDK for Nofinite Identity Provider. Designed exclusively for the App Router (`app/`), it provides zero-config route handlers, RSC-compatible session getters, and Edge middleware for protecting your application.

## Installation

```bash
npm install @nofinite/nid-node @nofinite/nid-nextjs
```

## Usage

### 1. Magic Route Handlers

Create a catch-all route at `app/api/auth/[nofinite]/route.ts`:

```typescript
import { handleAuth } from '@nofinite/nid-nextjs';
import { createNofiniteClient } from '@nofinite/nid-node';

const client = createNofiniteClient({
  clientId: process.env.NOFINITE_CLIENT_ID!,
  clientSecret: process.env.NOFINITE_CLIENT_SECRET!,
  redirectUri: 'http://localhost:3000/api/auth/callback',
});

// This automatically exposes:
// - GET /api/auth/login
// - GET /api/auth/callback
// - GET /api/auth/logout
export const GET = handleAuth(client);
```

### 2. Fetch Session in Server Components

Easily extract the authenticated user securely inside React Server Components:

```tsx
import { getAuthSession } from '@nofinite/nid-nextjs';
import Link from 'next/link';

export default async function Dashboard() {
  const session = await getAuthSession();

  if (!session) {
    return <Link href="/api/auth/login">Please Login</Link>;
  }

  return (
    <div>
      <h1>Welcome, {session.user.name}</h1>
      <Link href="/api/auth/logout">Logout</Link>
    </div>
  );
}
```

### 3. Protect Entire Routes (Edge Middleware)

Create a `middleware.ts` in your root folder:

```typescript
import { createAuthMiddleware } from '@nofinite/nid-nextjs';
import { createNofiniteClient } from '@nofinite/nid-node';

const client = createNofiniteClient({
  clientId: process.env.NOFINITE_CLIENT_ID!,
});

export default createAuthMiddleware(client);

export const config = {
  matcher: ['/dashboard/:path*'], // Routes to protect
};
```
