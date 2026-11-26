import { createTokenVerifier, type TokenVerifier } from '../core/verify.js';
import { createSealedCookieCodec } from './aead.js';
import { getRequestCookie } from './cookies.js';
import type {
  CreateAuthMiddlewareOptions,
  NextAuthRequest,
  NidAppSession,
} from './types.js';

interface StoredSessionRef {
  sid: string;
  expiresAt: number;
}

const DEFAULT_SESSION_COOKIE = 'nid_session';

function matchesPublicPath(pathname: string, publicPaths: string[]): boolean {
  for (const prefix of publicPaths) {
    if (pathname === prefix || pathname.startsWith(`${prefix.replace(/\/+$/, '')}/`)) {
      return true;
    }
  }
  return false;
}

function isApiRequest(req: NextAuthRequest, pathname: string, apiPrefix: string): boolean {
  if (pathname.startsWith(apiPrefix)) {
    return true;
  }
  const accept = req.headers.get('accept') ?? '';
  return accept.includes('application/json') && !accept.includes('text/html');
}

function nextResponse(): Response {
  return new Response(null, {
    status: 200,
    headers: {
      'x-middleware-next': '1',
    },
  });
}

function unauthorizedJson(code = 'unauthorized'): Response {
  return new Response(JSON.stringify({ error: code, message: 'Unauthorized' }), {
    status: 401,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
    },
  });
}

/**
 * Edge-compatible Next.js middleware verifying either `Authorization: Bearer` access tokens
 * (`RS256` + `token_use === 'access'`) or encrypted AES-256-GCM `nid_session` cookies.
 */
export function createAuthMiddleware(options: CreateAuthMiddlewareOptions) {
  const codec = createSealedCookieCodec(options.sessionSecret);
  const cookieName = options.sessionCookieName ?? DEFAULT_SESSION_COOKIE;
  const loginPath = options.loginPath ?? '/api/auth/login';
  const apiPrefix = options.apiPrefix ?? '/api/';
  const publicPaths = options.publicPaths ?? ['/api/auth'];

  let verifier: TokenVerifier | null = null;
  if (options.clientId) {
    verifier = createTokenVerifier({
      clientId: options.clientId,
      idpUrl: options.idpUrl,
      tenantId: options.tenantId,
      fetch: options.fetch,
    });
  }

  return async function authMiddleware(req: NextAuthRequest): Promise<Response> {
    const parsedUrl = req.nextUrl ?? new URL(req.url);
    const { pathname, search, origin } = parsedUrl;

    if (matchesPublicPath(pathname, publicPaths)) {
      return nextResponse();
    }

    const authHeader = req.headers.get('authorization');
    if (authHeader && authHeader.startsWith('Bearer ')) {
      const token = authHeader.slice(7).trim();
      if (!token || !verifier) {
        return unauthorizedJson('invalid_token');
      }
      try {
        await verifier.verifyAccessToken(token);
        return nextResponse();
      } catch {
        return unauthorizedJson('invalid_token');
      }
    }

    const rawSessionCookie = getRequestCookie(req, cookieName);
    if (rawSessionCookie) {
      const unsealed = await codec.unseal<NidAppSession | StoredSessionRef>(rawSessionCookie);
      if (unsealed && typeof unsealed.expiresAt === 'number' && unsealed.expiresAt > Date.now()) {
        if ('sid' in unsealed && typeof unsealed.sid === 'string') {
          if (options.sessionStore) {
            const stored = await options.sessionStore.get(unsealed.sid);
            if (stored && stored.expiresAt > Date.now() && (!options.tenantId || stored.tid === options.tenantId)) {
              return nextResponse();
            }
          }
        } else {
          const appSession = unsealed as NidAppSession;
          if (appSession.sub && (!options.tenantId || appSession.tid === options.tenantId)) {
            return nextResponse();
          }
        }
      }
    }

    if (isApiRequest(req, pathname, apiPrefix)) {
      return unauthorizedJson();
    }

    const returnTo = encodeURIComponent(`${pathname}${search}`);
    return new Response(null, {
      status: 302,
      headers: {
        Location: `${origin}${loginPath}?returnTo=${returnTo}`,
      },
    });
  };
}
