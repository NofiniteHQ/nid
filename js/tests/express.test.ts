import { describe, expect, it, vi } from 'vitest';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import type { NextFunction, Request, Response } from 'express';
import { createNidClient } from '../src/node/index.js';
import {
  createRequireAuth,
  requireAmr,
  requireScopes,
  requireTenant,
  type NidAuthenticatedRequest,
} from '../src/express/index.js';

function createMockRes() {
  let statusCode = 200;
  let body: unknown;
  const headers: Record<string, string> = {};
  const res = {
    setHeader(name: string, value: string) {
      headers[name.toLowerCase()] = value;
      return res;
    },
    status(code: number) {
      statusCode = code;
      return res;
    },
    json(payload: unknown) {
      body = payload;
      return res;
    },
    getStatus: () => statusCode,
    getBody: () => body,
    getHeaders: () => headers,
  };
  return res as unknown as Response & {
    getStatus: () => number;
    getBody: () => unknown;
    getHeaders: () => Record<string, string>;
  };
}

describe('Express auth middleware & guards', () => {
  it('enforces access tokens without leaking error details, then validates scopes/tenant/amr', async () => {
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const jwk = await exportJWK(publicKey);
    jwk.kid = 'exp-k1';
    jwk.use = 'sig';
    jwk.alg = 'RS256';

    const client = createNidClient({
      clientId: 'api-svc',
      idpUrl: 'https://auth.example.test',
      fetch: async () =>
        new Response(JSON.stringify({ keys: [jwk] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });

    const accessJwt = await new SignJWT({
      token_use: 'access',
      tid: 'tenant-a',
      scp: ['read:billing', 'write:billing'],
      amr: ['pwd', 'mfa'],
    })
      .setProtectedHeader({ alg: 'RS256', kid: 'exp-k1' })
      .setIssuer('https://auth.example.test')
      .setSubject('usr-7')
      .setAudience('api-svc')
      .setExpirationTime('1h')
      .sign(privateKey);

    const idJwt = await new SignJWT({
      token_use: 'id',
      tid: 'tenant-a',
    })
      .setProtectedHeader({ alg: 'RS256', kid: 'exp-k1' })
      .setIssuer('https://auth.example.test')
      .setSubject('usr-7')
      .setAudience('api-svc')
      .setExpirationTime('1h')
      .sign(privateKey);

    const authMw = createRequireAuth(client);

    // ID token rejected generically with zero internal error leak
    const idRes = createMockRes();
    const idNext = vi.fn() as unknown as NextFunction;
    await authMw({ headers: { authorization: `Bearer ${idJwt}` } } as Request, idRes, idNext);
    expect(idRes.getStatus()).toBe(401);
    expect(idRes.getBody()).toEqual({ error: 'invalid_token', message: 'Unauthorized' });
    expect(idNext).not.toHaveBeenCalled();

    // Valid access token attaches nidSession
    const okReq = { headers: { authorization: `Bearer ${accessJwt}`, 'x-tenant': 'tenant-a' } } as unknown as NidAuthenticatedRequest;
    const okRes = createMockRes();
    const okNext = vi.fn() as unknown as NextFunction;
    await authMw(okReq, okRes, okNext);
    expect(okNext).toHaveBeenCalledTimes(1);
    expect(okReq.nidSession?.sub).toBe('usr-7');

    const scopeNext = vi.fn() as unknown as NextFunction;
    requireScopes('read:billing', 'write:billing')(okReq, createMockRes(), scopeNext);
    expect(scopeNext).toHaveBeenCalledTimes(1);

    const missingScopeRes = createMockRes();
    requireScopes('admin:all')(okReq, missingScopeRes, vi.fn() as unknown as NextFunction);
    expect(missingScopeRes.getStatus()).toBe(403);

    const tenantNext = vi.fn() as unknown as NextFunction;
    requireTenant((r) => String(r.headers['x-tenant']))(okReq, createMockRes(), tenantNext);
    expect(tenantNext).toHaveBeenCalledTimes(1);

    const amrNext = vi.fn() as unknown as NextFunction;
    requireAmr('mfa')(okReq, createMockRes(), amrNext);
    expect(amrNext).toHaveBeenCalledTimes(1);

    const missingAmrRes = createMockRes();
    requireAmr('hwk')(okReq, missingAmrRes, vi.fn() as unknown as NextFunction);
    expect(missingAmrRes.getStatus()).toBe(403);
  });
});
