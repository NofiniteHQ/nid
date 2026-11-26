import { createNidClient } from '@nofinite/nid/node';
import { createAuthMiddleware, getAuthSession, handleAuth } from '@nofinite/nid/next';

export const nidClient = createNidClient({
  clientId: process.env.NID_CLIENT_ID ?? '',
  clientSecret: process.env.NID_CLIENT_SECRET ?? '',
  redirectUri: `${process.env.NEXT_PUBLIC_BASE_URL ?? 'http://localhost:3000'}/api/auth/callback`,
  idpUrl: process.env.NID_IDP_URL,
});

// App Router route handler: app/api/auth/[nofinite]/route.ts
export const GET = handleAuth(nidClient, {
  sessionSecret: process.env.NID_SESSION_SECRET,
});

// Edge Middleware: middleware.ts
export const middleware = createAuthMiddleware({
  clientId: process.env.NID_CLIENT_ID,
  idpUrl: process.env.NID_IDP_URL,
  sessionSecret: process.env.NID_SESSION_SECRET ?? '',
});

export async function loadDashboardSession() {
  return getAuthSession({ sessionSecret: process.env.NID_SESSION_SECRET });
}
