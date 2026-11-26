import { describe, expect, it } from 'vitest';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { computeAtHash, NidConfigError } from '../src/core/index.js';
import { createNidClient } from '../src/node/index.js';
import {
  createAuthMiddleware,
  createSealedCookieCodec,
  getAuthSession,
  handleAuth,
  type NidAppSession,
  type SessionStore,
} from '../src/next/index.js';

const STRONG_SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef';

function extractCookieValue(setCookies: string[], name: string): string | undefined {
  for (const header of setCookies) {
    const firstPart = header.split(';')[0];
    const eq = firstPart.indexOf('=');
    if (eq > 0 && firstPart.slice(0, eq) === name) {
      return decodeURIComponent(firstPart.slice(eq + 1));
    }
  }
  return undefined;
}

describe('Next.js 16 AEAD cookies & fail-fast secrets', () => {
  it('fails fast on missing, short, or placeholder secrets and rejects tampered/wrong-key cookies', async () => {
    expect(() => createSealedCookieCodec(undefined)).toThrow(NidConfigError);
    expect(() => createSealedCookieCodec('too-short-secret')).toThrow(NidConfigError);
    expect(() => createSealedCookieCodec('changeme')).toThrow(NidConfigError);
    expect(() => createSealedCookieCodec('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')).toThrow(NidConfigError);

    const codec = createSealedCookieCodec(STRONG_SECRET);
    const otherCodec = createSealedCookieCodec('fedcba9876543210fedcba9876543210fedcba9876543210');

    const sealed = await codec.seal({ hello: 'nofinite' });
    expect(await codec.unseal(sealed)).toEqual({ hello: 'nofinite' });
    expect(await otherCodec.unseal(sealed)).toBeNull();
    expect(await codec.unseal(`${sealed.slice(0, -2)}AA`)).toBeNull();

    const oversized = 'x'.repeat(4000);
    await expect(codec.seal({ data: oversized })).rejects.toThrow(/exceeds 3800 bytes/);
  });

  it('runs Next.js 16 async params /login -> /callback -> getAuthSession -> Edge middleware -> /logout', async () => {
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const jwk = await exportJWK(publicKey);
    jwk.kid = 'next-k1';
    jwk.use = 'sig';
    jwk.alg = 'RS256';

    let capturedNonce = '';
    const revokedTokens: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('/.well-known/jwks.json')) {
        return new Response(JSON.stringify({ keys: [jwk] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/token')) {
        const accessToken = await new SignJWT({
          token_use: 'access',
          reg: 'in',
          tid: 'org-9',
          amr: ['pwd', 'mfa'],
          scp: ['openid', 'email'],
        })
          .setProtectedHeader({ alg: 'RS256', kid: 'next-k1' })
          .setIssuer('https://auth.example.test')
          .setSubject('usr-next')
          .setAudience('next-cid')
          .setExpirationTime('1h')
          .sign(privateKey);

        const idToken = await new SignJWT({
          token_use: 'id',
          reg: 'in',
          tid: 'org-9',
          nonce: capturedNonce,
          at_hash: await computeAtHash(accessToken),
          email: 'user@nofinite.com',
          email_verified: true,
          name: 'Ada',
        })
          .setProtectedHeader({ alg: 'RS256', kid: 'next-k1' })
          .setIssuer('https://auth.example.test')
          .setSubject('usr-next')
          .setAudience('next-cid')
          .setExpirationTime('1h')
          .sign(privateKey);

        return new Response(
          JSON.stringify({
            access_token: accessToken,
            id_token: idToken,
            refresh_token: 'rt-secret-next',
            expires_in: 3600,
            token_type: 'Bearer',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/revoke')) {
        const params = new URLSearchParams(String(init?.body ?? ''));
        revokedTokens.push(params.get('token') ?? '');
        return new Response(null, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    };

    const client = createNidClient({
      clientId: 'next-cid',
      clientSecret: 'next-secret',
      idpUrl: 'https://auth.example.test',
      redirectUri: 'https://app.nofinite.com/api/auth/callback',
      fetch: mockFetch,
    });

    const authHandler = handleAuth(client, {
      sessionSecret: STRONG_SECRET,
      baseUrl: 'https://app.nofinite.com',
    });

    // 1. /login blocks open-redirect //evil.com and sets AES-256-GCM nid_tx cookie
    const loginRes = await authHandler(
      new Request('https://app.nofinite.com/api/auth/login?returnTo=//evil.com'),
      { params: Promise.resolve({ nofinite: 'login' }) },
    );
    expect(loginRes.status).toBe(302);
    const authorizeUrl = new URL(loginRes.headers.get('location')!);
    const state = authorizeUrl.searchParams.get('state')!;
    capturedNonce = authorizeUrl.searchParams.get('nonce')!;
    expect(state).toHaveLength(43);
    expect(capturedNonce).toHaveLength(43);
    expect(authorizeUrl.searchParams.get('code_challenge_method')).toBe('S256');

    const loginCookies = loginRes.headers.getSetCookie();
    const txCookie = extractCookieValue(loginCookies, 'nid_tx');
    expect(txCookie).toBeDefined();
    expect(loginCookies[0]).toContain('HttpOnly');
    expect(loginCookies[0]).toContain('Secure');
    expect(loginCookies[0]).toContain('SameSite=Lax');

    // 2. Callback with mismatched state fails cleanly with 400
    const badCbRes = await authHandler(
      new Request(`https://app.nofinite.com/api/auth/callback?code=c1&state=tampered`, {
        headers: { cookie: `nid_tx=${encodeURIComponent(txCookie!)}` },
      }),
      { params: Promise.resolve({ nofinite: 'callback' }) },
    );
    expect(badCbRes.status).toBe(400);

    // 3. Valid callback verifies ID token, redirects safely to '/', sets sealed nid_session
    const cbRes = await authHandler(
      new Request(`https://app.nofinite.com/api/auth/callback?code=c1&state=${encodeURIComponent(state)}`, {
        headers: { cookie: `nid_tx=${encodeURIComponent(txCookie!)}` },
      }),
      { params: Promise.resolve({ nofinite: ['callback'] }) },
    );
    expect(cbRes.status).toBe(302);
    expect(cbRes.headers.get('location')).toBe('https://app.nofinite.com/');
    const cbCookies = cbRes.headers.getSetCookie();
    const sessionCookie = extractCookieValue(cbCookies, 'nid_session');
    expect(sessionCookie).toBeDefined();
    expect(sessionCookie).not.toContain('rt-secret-next'); // Encrypted, not plaintext

    // 4. getAuthSession decrypts and returns typed NidAppSession
    const loadedSession = await getAuthSession({
      sessionSecret: STRONG_SECRET,
      cookieValue: sessionCookie,
    });
    expect(loadedSession?.sub).toBe('usr-next');
    expect(loadedSession?.tid).toBe('org-9');
    expect(loadedSession?.reg).toBe('in');

    // 5. Edge Middleware allows authenticated cookie, rejects anonymous API, redirects anonymous page
    const mw = createAuthMiddleware({
      clientId: 'next-cid',
      idpUrl: 'https://auth.example.test',
      sessionSecret: STRONG_SECRET,
      fetch: mockFetch,
    });

    const allowedPage = await mw(
      new Request('https://app.nofinite.com/dashboard', {
        headers: { cookie: `nid_session=${encodeURIComponent(sessionCookie!)}` },
      }),
    );
    expect(allowedPage.status).toBe(200);
    expect(allowedPage.headers.get('x-middleware-next')).toBe('1');

    const allowedApi = await mw(
      new Request('https://app.nofinite.com/api/me', {
        headers: { Authorization: `Bearer ${loadedSession!.accessToken}` },
      }),
    );
    expect(allowedApi.status).toBe(200);

    const anonApi = await mw(new Request('https://app.nofinite.com/api/me'));
    expect(anonApi.status).toBe(401);

    const anonPage = await mw(new Request('https://app.nofinite.com/dashboard?tab=billing'));
    expect(anonPage.status).toBe(302);
    expect(anonPage.headers.get('location')).toBe(
      'https://app.nofinite.com/api/auth/login?returnTo=%2Fdashboard%3Ftab%3Dbilling',
    );

    // 6. Logout revokes refresh token & expires cookie
    const logoutRes = await authHandler(
      new Request('https://app.nofinite.com/api/auth/logout', {
        headers: { cookie: `nid_session=${encodeURIComponent(sessionCookie!)}` },
      }),
      { params: Promise.resolve({ nofinite: 'logout' }) },
    );
    expect(logoutRes.status).toBe(302);
    expect(revokedTokens).toEqual(['rt-secret-next']);
    expect(logoutRes.headers.get('location')).toContain('https://auth.example.test/logout');

    // 7. Pluggable SessionStore flow keeps cookie compact with only sid
    const storeMap = new Map<string, NidAppSession>();
    const sessionStore: SessionStore = {
      async get(sid) {
        return storeMap.get(sid) ?? null;
      },
      async set(sid, s) {
        storeMap.set(sid, s);
      },
      async delete(sid) {
        storeMap.delete(sid);
      },
    };
    const storeHandler = handleAuth(client, {
      sessionSecret: STRONG_SECRET,
      baseUrl: 'https://app.nofinite.com',
      sessionStore,
    });
    const loginRes2 = await storeHandler(
      new Request('https://app.nofinite.com/api/auth/login'),
      { params: Promise.resolve({ nofinite: 'login' }) },
    );
    const authUrl2 = new URL(loginRes2.headers.get('location')!);
    const state2 = authUrl2.searchParams.get('state')!;
    capturedNonce = authUrl2.searchParams.get('nonce')!;
    const tx2 = extractCookieValue(loginRes2.headers.getSetCookie(), 'nid_tx')!;
    const cbRes2 = await storeHandler(
      new Request(`https://app.nofinite.com/api/auth/callback?code=c2&state=${encodeURIComponent(state2)}`, {
        headers: { cookie: `nid_tx=${encodeURIComponent(tx2)}` },
      }),
      { params: Promise.resolve({ nofinite: 'callback' }) },
    );
    const sidCookie = extractCookieValue(cbRes2.headers.getSetCookie(), 'nid_session')!;
    expect(storeMap.size).toBe(1);
    const storedSess = await getAuthSession({
      sessionSecret: STRONG_SECRET,
      cookieValue: sidCookie,
      sessionStore,
    });
    expect(storedSess?.sub).toBe('usr-next');
  });
});
