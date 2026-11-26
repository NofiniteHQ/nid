import { constantTimeEqual, generateNonce, generatePKCE, generateState } from '../core/crypto.js';
import type { AuthUrlOptions, LogoutOptions, NidSession, TokenSet, VerifyIDTokenOptions } from '../core/types.js';
import { createSealedCookieCodec } from './aead.js';
import {
  getRequestCookie,
  sanitizeReturnTo,
  serializeSetCookie,
  shouldUseSecureCookie,
} from './cookies.js';
import type {
  HandleAuthOptions,
  NextAuthRequest,
  NidAppSession,
} from './types.js';

export interface NextAuthClient {
  getAuthUrl(options: AuthUrlOptions): string;
  exchangeCode(code: string, codeVerifier?: string): Promise<TokenSet>;
  verifyIDToken(idToken: string, options?: VerifyIDTokenOptions): Promise<NidSession>;
  revokeToken(token: string): Promise<void>;
  getLogoutUrl(options?: LogoutOptions): string;
}

interface SealedTransactionPayload {
  state: string;
  nonce: string;
  verifier: string;
  returnTo: string;
  exp: number;
}

interface StoredSessionRef {
  sid: string;
  expiresAt: number;
}

const DEFAULT_SESSION_COOKIE = 'nid_session';
const DEFAULT_TX_COOKIE = 'nid_tx';
const TX_MAX_AGE_SECONDS = 600;

function jsonResponse(body: unknown, status: number, extraHeaders?: Headers): Response {
  const headers = extraHeaders ?? new Headers();
  headers.set('Content-Type', 'application/json');
  headers.set('Cache-Control', 'no-store');
  return new Response(JSON.stringify(body), { status, headers });
}

function resolveRequestOrigin(req: NextAuthRequest, baseUrlOverride?: string): string {
  if (baseUrlOverride) {
    return baseUrlOverride.replace(/\/+$/, '');
  }
  if (typeof process !== 'undefined' && process.env?.NEXT_PUBLIC_BASE_URL) {
    return process.env.NEXT_PUBLIC_BASE_URL.replace(/\/+$/, '');
  }
  if (req.nextUrl?.origin) {
    return req.nextUrl.origin;
  }
  return new URL(req.url).origin;
}

function getSearchParams(req: NextAuthRequest): URLSearchParams {
  if (req.nextUrl) {
    return req.nextUrl.searchParams;
  }
  return new URL(req.url).searchParams;
}

export function handleAuth(client: NextAuthClient, options: HandleAuthOptions = {}) {
  const sessionSecret =
    options.sessionSecret ??
    (typeof process !== 'undefined' ? process.env?.NID_SESSION_SECRET : undefined);

  // Fail fast during startup/handler wiring when NID_SESSION_SECRET is missing or <32 bytes.
  const codec = createSealedCookieCodec(sessionSecret);
  const sessionCookieName = options.sessionCookieName ?? DEFAULT_SESSION_COOKIE;
  const txCookieName = options.txCookieName ?? DEFAULT_TX_COOKIE;
  const defaultReturnTo = sanitizeReturnTo(options.defaultReturnTo, '/');

  return async function routeHandler(
    req: NextAuthRequest,
    context: { params: Promise<{ nofinite?: string | string[] }> },
  ): Promise<Response> {
    const resolvedParams = await context.params;
    const action = Array.isArray(resolvedParams.nofinite)
      ? resolvedParams.nofinite[0] ?? ''
      : resolvedParams.nofinite ?? '';

    const baseUrl = resolveRequestOrigin(req, options.baseUrl);
    const secure = shouldUseSecureCookie(baseUrl, options.cookieSecure);
    const searchParams = getSearchParams(req);

    if (action === 'login') {
      const state = generateState();
      const nonce = generateNonce();
      const pkce = await generatePKCE();
      const returnTo = sanitizeReturnTo(searchParams.get('returnTo'), defaultReturnTo);

      const sealedTx = await codec.seal({
        state,
        nonce,
        verifier: pkce.codeVerifier,
        returnTo,
        exp: Date.now() + TX_MAX_AGE_SECONDS * 1000,
      } satisfies SealedTransactionPayload);

      const authUrl = client.getAuthUrl({
        state,
        nonce,
        codeChallenge: pkce.codeChallenge,
        codeChallengeMethod: 'S256',
      });

      const headers = new Headers();
      headers.set('Location', authUrl);
      headers.append(
        'Set-Cookie',
        serializeSetCookie(txCookieName, sealedTx, {
          httpOnly: true,
          secure,
          sameSite: 'Lax',
          maxAge: TX_MAX_AGE_SECONDS,
          path: '/',
        }),
      );
      return new Response(null, { status: 302, headers });
    }

    if (action === 'callback') {
      const headers = new Headers();
      headers.append(
        'Set-Cookie',
        serializeSetCookie(txCookieName, '', {
          httpOnly: true,
          secure,
          sameSite: 'Lax',
          maxAge: 0,
          path: '/',
        }),
      );

      const oauthError = searchParams.get('error');
      if (oauthError) {
        return jsonResponse(
          { error: 'oauth_error', message: 'Authorization failed' },
          400,
          headers,
        );
      }

      const code = searchParams.get('code');
      const state = searchParams.get('state');
      if (!code || !state) {
        return jsonResponse(
          { error: 'invalid_request', message: 'Missing code or state parameter' },
          400,
          headers,
        );
      }

      const rawTxCookie = getRequestCookie(req, txCookieName);
      const tx = rawTxCookie ? await codec.unseal<SealedTransactionPayload>(rawTxCookie) : null;
      if (!tx || typeof tx.exp !== 'number' || Date.now() > tx.exp) {
        return jsonResponse(
          { error: 'invalid_state', message: 'Missing or expired OAuth transaction' },
          400,
          headers,
        );
      }

      if (!tx.state || !constantTimeEqual(tx.state, state)) {
        return jsonResponse(
          { error: 'state_mismatch', message: 'OAuth state validation failed' },
          400,
          headers,
        );
      }

      try {
        const tokenSet = await client.exchangeCode(code, tx.verifier);
        if (!tokenSet.id_token) {
          return jsonResponse(
            { error: 'invalid_token', message: 'Missing id_token in token response' },
            502,
            headers,
          );
        }

        const verified = await client.verifyIDToken(tokenSet.id_token, {
          nonce: tx.nonce,
          accessToken: tokenSet.access_token,
        });

        const ttlSeconds = tokenSet.expires_in > 0 ? tokenSet.expires_in : 3600;
        const appSession: NidAppSession = {
          sub: verified.sub,
          tid: verified.tid,
          reg: verified.reg,
          amr: verified.amr,
          scp: verified.scp,
          email: verified.email,
          emailVerified: verified.emailVerified,
          name: verified.name,
          expiresAt: Date.now() + ttlSeconds * 1000,
          accessToken: tokenSet.access_token,
          refreshToken: tokenSet.refresh_token,
        };

        if (options.onSessionCreated) {
          await options.onSessionCreated(appSession);
        }

        let sealedSession: string;
        if (options.sessionStore) {
          const sid = generateNonce();
          await options.sessionStore.set(sid, appSession, ttlSeconds);
          sealedSession = await codec.seal({
            sid,
            expiresAt: appSession.expiresAt,
          } satisfies StoredSessionRef);
        } else {
          sealedSession = await codec.seal(appSession);
        }

        headers.append(
          'Set-Cookie',
          serializeSetCookie(sessionCookieName, sealedSession, {
            httpOnly: true,
            secure,
            sameSite: 'Lax',
            maxAge: ttlSeconds,
            path: '/',
          }),
        );
        const safeReturnTo = sanitizeReturnTo(tx.returnTo, defaultReturnTo);
        headers.set('Location', `${baseUrl}${safeReturnTo}`);
        return new Response(null, { status: 302, headers });
      } catch {
        return jsonResponse(
          { error: 'auth_callback_failed', message: 'Authentication callback failed' },
          500,
          headers,
        );
      }
    }

    if (action === 'logout') {
      const rawSessionCookie = getRequestCookie(req, sessionCookieName);
      if (rawSessionCookie) {
        const unsealed = await codec.unseal<NidAppSession | StoredSessionRef>(rawSessionCookie);
        if (unsealed && 'sid' in unsealed && options.sessionStore) {
          const stored = await options.sessionStore.get(unsealed.sid).catch(() => null);
          if (stored?.refreshToken) {
            await client.revokeToken(stored.refreshToken).catch(() => undefined);
          }
          await options.sessionStore.delete(unsealed.sid).catch(() => undefined);
        } else if (unsealed && 'refreshToken' in unsealed && unsealed.refreshToken) {
          await client.revokeToken(unsealed.refreshToken).catch(() => undefined);
        }
      }

      const redirectUrl = client.getLogoutUrl({
        postLogoutRedirectUri: baseUrl,
      });

      const headers = new Headers();
      headers.set('Location', redirectUrl);
      headers.append(
        'Set-Cookie',
        serializeSetCookie(sessionCookieName, '', {
          httpOnly: true,
          secure,
          sameSite: 'Lax',
          maxAge: 0,
          path: '/',
        }),
      );
      headers.append(
        'Set-Cookie',
        serializeSetCookie(txCookieName, '', {
          httpOnly: true,
          secure,
          sameSite: 'Lax',
          maxAge: 0,
          path: '/',
        }),
      );
      return new Response(null, { status: 302, headers });
    }

    return jsonResponse({ error: 'invalid_action', message: 'Unsupported auth action' }, 400);
  };
}
