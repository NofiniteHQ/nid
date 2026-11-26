import { describe, expect, it } from 'vitest';
import { exportJWK, generateKeyPair, jwtVerify, SignJWT } from 'jose';
import {
  BACKCHANNEL_LOGOUT_EVENT,
  DEFAULT_IDP_URL,
  NidOAuthError,
  NidTokenError,
  computeAtHash,
  generateNonce,
  generatePKCE,
  generateState,
} from '../src/core/index.js';
import { createNidClient } from '../src/node/index.js';

async function setupKeys(kid = 'test-kid') {
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const publicJwk = await exportJWK(publicKey);
  publicJwk.kid = kid;
  publicJwk.use = 'sig';
  publicJwk.alg = 'RS256';
  return { publicKey, privateKey, jwks: { keys: [publicJwk] } };
}

describe('Core CSPRNG & PKCE helpers', () => {
  it('generates 256-bit base64url PKCE S256 verifier/challenge, state, and nonce', async () => {
    const pkce = await generatePKCE();
    expect(pkce.codeVerifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(pkce.codeChallenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(pkce.codeChallengeMethod).toBe('S256');
    expect(pkce.codeChallenge).not.toBe(pkce.codeVerifier);

    const state1 = generateState();
    const state2 = generateState();
    const nonce = generateNonce();
    expect(state1).toHaveLength(43);
    expect(state1).not.toBe(state2);
    expect(nonce).toHaveLength(43);
  });
});

describe('NidClient token auth methods & RS256 verification', () => {
  it('defaults idpUrl to https://auth.nofinite.com and enforces access vs id vs logout tokens', async () => {
    const { privateKey, jwks } = await setupKeys('k1');
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === `${DEFAULT_IDP_URL}/.well-known/jwks.json`) {
        return new Response(JSON.stringify(jwks), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('not found', { status: 404 });
    };

    const client = createNidClient({
      clientId: 'cid-app',
      fetch: mockFetch,
    });
    expect(client.idpUrl).toBe('https://auth.nofinite.com');

    const accessToken = await new SignJWT({
      token_use: 'access',
      reg: 'in',
      tid: 'org-1',
      amr: ['pwd', 'mfa'],
      scp: ['openid', 'read:projects'],
    })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(DEFAULT_IDP_URL)
      .setSubject('usr-1')
      .setAudience('cid-app')
      .setJti('jti-acc-1')
      .setExpirationTime('1h')
      .sign(privateKey);

    const atHash = await computeAtHash(accessToken);
    const idToken = await new SignJWT({
      token_use: 'id',
      reg: 'in',
      tid: 'org-1',
      nonce: 'nonce-123',
      at_hash: atHash,
      email: 'dev@nofinite.com',
      email_verified: true,
    })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(DEFAULT_IDP_URL)
      .setSubject('usr-1')
      .setAudience('cid-app')
      .setExpirationTime('1h')
      .sign(privateKey);

    const accSess = await client.verifyAccessToken(accessToken);
    expect(accSess.sub).toBe('usr-1');
    expect(accSess.reg).toBe('in');
    expect(accSess.amr).toEqual(['pwd', 'mfa']);
    expect(accSess.scp).toEqual(['openid', 'read:projects']);
    expect(accSess.jti).toBe('jti-acc-1');

    // Token confusion guard: ID token rejected by verifyAccessToken
    await expect(client.verifyAccessToken(idToken)).rejects.toThrow(NidTokenError);

    const idSess = await client.verifyIDToken(idToken, {
      nonce: 'nonce-123',
      accessToken,
    });
    expect(idSess.email).toBe('dev@nofinite.com');
    expect(idSess.emailVerified).toBe(true);

    await expect(client.verifyIDToken(idToken, { nonce: 'wrong' })).rejects.toThrow(/nonce/i);
    await expect(client.verifyIDToken(idToken, { accessToken: 'tampered' })).rejects.toThrow(/at_hash/i);

    const logoutToken = await new SignJWT({
      sid: 'sess-77',
      events: { [BACKCHANNEL_LOGOUT_EVENT]: {} },
    })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(DEFAULT_IDP_URL)
      .setSubject('usr-1')
      .setAudience('cid-app')
      .setJti('jti-logout-1')
      .setIssuedAt()
      .sign(privateKey);

    const logoutClaims = await client.verifyLogoutToken(logoutToken);
    expect(logoutClaims.sid).toBe('sess-77');

    const badLogoutWithNonce = await new SignJWT({
      nonce: 'invalid',
      events: { [BACKCHANNEL_LOGOUT_EVENT]: {} },
    })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(DEFAULT_IDP_URL)
      .setSubject('usr-1')
      .setAudience('cid-app')
      .setJti('jti-logout-2')
      .sign(privateKey);
    await expect(client.verifyLogoutToken(badLogoutWithNonce)).rejects.toThrow(/nonce/i);
  });

  it('uses client_secret_basic by default, supports post/private_key_jwt/none, and parses OAuth errors', async () => {
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const captured: Array<{ url: string; authHeader: string | null; body: URLSearchParams }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const headers = new Headers(init?.headers);
      const body = new URLSearchParams(String(init?.body ?? ''));
      captured.push({ url, authHeader: headers.get('authorization'), body });

      if (body.get('code') === 'bad-code') {
        return new Response(JSON.stringify({ error: 'invalid_grant', error_description: 'bad code' }), {
          status: 400,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(
        JSON.stringify({ access_token: 'at', id_token: 'it', refresh_token: 'rt', expires_in: 3600, token_type: 'Bearer' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    // 1. Default Basic Auth
    const basicClient = createNidClient({
      clientId: 'cid-basic',
      clientSecret: 'sec-basic',
      redirectUri: 'https://app.example.com/cb',
      fetch: mockFetch,
    });
    await basicClient.exchangeCode('ok', 'ver');
    expect(captured[0].authHeader).toBe(`Basic ${btoa('cid-basic:sec-basic')}`);
    expect(captured[0].body.get('client_secret')).toBeNull();

    // 2. Post Auth
    const postClient = createNidClient({
      clientId: 'cid-post',
      clientSecret: 'sec-post',
      tokenAuthMethod: 'client_secret_post',
      fetch: mockFetch,
    });
    await postClient.exchangeRefreshToken('rt-1');
    expect(captured[1].authHeader).toBeNull();
    expect(captured[1].body.get('client_id')).toBe('cid-post');
    expect(captured[1].body.get('client_secret')).toBe('sec-post');

    // 3. private_key_jwt Auth
    const jwtClient = createNidClient({
      clientId: 'cid-jwt',
      tokenAuthMethod: 'private_key_jwt',
      privateKey,
      keyId: 'assert-k1',
      fetch: mockFetch,
    });
    await jwtClient.exchangeCode('ok');
    const assertion = captured[2].body.get('client_assertion')!;
    expect(captured[2].body.get('client_assertion_type')).toBe(
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    );
    const verified = await jwtVerify(assertion, publicKey, {
      issuer: 'cid-jwt',
      subject: 'cid-jwt',
      audience: `${DEFAULT_IDP_URL}/token`,
    });
    expect(typeof verified.payload.jti).toBe('string');

    // 4. Public PKCE none Auth on /revoke omits Basic auth
    const publicClient = createNidClient({
      clientId: 'cid-pub',
      fetch: mockFetch,
    });
    await publicClient.revokeToken('rt-1');
    expect(captured[3].authHeader).toBeNull();
    expect(captured[3].body.get('client_id')).toBe('cid-pub');

    // 5. OAuthError parsing
    await expect(basicClient.exchangeCode('bad-code', 'ver')).rejects.toThrow(NidOAuthError);
  });
});
