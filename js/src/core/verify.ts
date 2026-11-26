import { createRemoteJWKSet, customFetch, jwtVerify, type JWTPayload } from 'jose';
import {
  BACKCHANNEL_LOGOUT_EVENT,
  DEFAULT_CLOCK_TOLERANCE_SECONDS,
  DEFAULT_IDP_URL,
  DEFAULT_TIMEOUT_MS,
} from './constants.js';
import { computeAtHash, constantTimeEqual } from './crypto.js';
import { NidConfigError, NidTokenError } from './errors.js';
import {
  LogoutClaims,
  NidClaims,
  NidSession,
  VerifyIDTokenOptions,
} from './types.js';

export interface VerifierConfig {
  clientId: string;
  idpUrl?: string;
  tenantId?: string;
  clockToleranceSeconds?: number;
  fetch?: typeof fetch;
  timeoutMs?: number;
}

export interface TokenVerifier {
  readonly idpUrl: string;
  verifyToken(token: string): Promise<NidSession>;
  verifyAccessToken(token: string): Promise<NidSession>;
  verifyIDToken(idToken: string, options?: VerifyIDTokenOptions): Promise<NidSession>;
  verifyLogoutToken(logoutToken: string): Promise<LogoutClaims>;
}

export function normalizeIdpUrl(rawUrl?: string): string {
  const candidate = (rawUrl ?? '').trim() || DEFAULT_IDP_URL;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new NidConfigError(`nid: invalid idpUrl "${candidate}"`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new NidConfigError(`nid: idpUrl must use http or https scheme, got "${parsed.protocol}"`);
  }
  return candidate.replace(/\/+$/, '');
}

export function createTimeoutFetch(
  customFetchImpl?: typeof fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
): typeof fetch {
  const baseFetch = customFetchImpl ?? globalThis.fetch;
  if (!baseFetch) {
    throw new NidConfigError('nid: fetch API is unavailable in this runtime');
  }
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const callerSignal = init?.signal;
    const onCallerAbort = () => controller.abort();

    if (callerSignal) {
      if (callerSignal.aborted) {
        controller.abort();
      } else {
        callerSignal.addEventListener('abort', onCallerAbort, { once: true });
      }
    }

    try {
      return await baseFetch(input, {
        ...init,
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
      if (callerSignal) {
        callerSignal.removeEventListener('abort', onCallerAbort);
      }
    }
  };
}

function toStringArray(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    return raw.filter((v): v is string => typeof v === 'string' && v.length > 0);
  }
  if (typeof raw === 'string' && raw.trim().length > 0) {
    return raw.trim().split(/\s+/);
  }
  return [];
}

function buildSession(payload: JWTPayload, requiredTenantId?: string): NidSession {
  const claims = payload as NidClaims;
  const sub = typeof claims.sub === 'string' ? claims.sub : '';
  if (!sub) {
    throw new NidTokenError('nid: token missing sub claim');
  }

  const tid = typeof claims.tid === 'string' ? claims.tid : undefined;
  if (requiredTenantId && tid !== requiredTenantId) {
    throw new NidTokenError('nid: strict tenant mismatch', 'tenant_mismatch', 403);
  }

  const scp = toStringArray(claims.scp).length > 0 ? toStringArray(claims.scp) : toStringArray(claims.scope);

  return {
    sub,
    tid,
    reg: typeof claims.reg === 'string' ? claims.reg : undefined,
    amr: toStringArray(claims.amr),
    scp,
    jti: typeof claims.jti === 'string' ? claims.jti : undefined,
    tokenUse: typeof claims.token_use === 'string' ? claims.token_use : undefined,
    email: typeof claims.email === 'string' ? claims.email : undefined,
    emailVerified: typeof claims.email_verified === 'boolean' ? claims.email_verified : undefined,
    name: typeof claims.name === 'string' ? claims.name : undefined,
    claims,
  };
}

export function createTokenVerifier(config: VerifierConfig): TokenVerifier {
  if (!config.clientId || !config.clientId.trim()) {
    throw new NidConfigError('nid: clientId is required');
  }

  const idpUrl = normalizeIdpUrl(config.idpUrl);
  const timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const clockTolerance = config.clockToleranceSeconds ?? DEFAULT_CLOCK_TOLERANCE_SECONDS;
  const wrappedFetch = createTimeoutFetch(config.fetch, timeoutMs);

  const jwks = createRemoteJWKSet(new URL(`${idpUrl}/.well-known/jwks.json`), {
    [customFetch]: wrappedFetch,
    cooldownDuration: 30_000,
    cacheMaxAge: 3_600_000,
  });

  async function verifyRaw(token: string, requireExp: boolean): Promise<JWTPayload> {
    if (!token || typeof token !== 'string' || !token.trim()) {
      throw new NidTokenError('nid: token is required');
    }

    try {
      const { payload } = await jwtVerify(token, jwks, {
        algorithms: ['RS256'],
        issuer: [idpUrl, `${idpUrl}/`],
        audience: config.clientId,
        clockTolerance,
      });

      if (requireExp && typeof payload.exp !== 'number') {
        throw new NidTokenError('nid: token missing exp claim');
      }
      return payload;
    } catch (err) {
      if (err instanceof NidTokenError) {
        throw err;
      }
      throw new NidTokenError('nid: token verification failed');
    }
  }

  return {
    idpUrl,

    async verifyToken(token: string): Promise<NidSession> {
      const payload = await verifyRaw(token, true);
      return buildSession(payload, config.tenantId);
    },

    async verifyAccessToken(token: string): Promise<NidSession> {
      const payload = await verifyRaw(token, true);
      const session = buildSession(payload, config.tenantId);
      if (session.tokenUse !== 'access') {
        throw new NidTokenError(
          `nid: expected access token, got "${session.tokenUse ?? 'unknown'}"`,
          'token_type_mismatch',
          401,
        );
      }
      return session;
    },

    async verifyIDToken(idToken: string, options?: VerifyIDTokenOptions): Promise<NidSession> {
      const payload = await verifyRaw(idToken, true);
      const session = buildSession(payload, config.tenantId);
      if (session.tokenUse !== 'id') {
        throw new NidTokenError(
          `nid: expected id token, got "${session.tokenUse ?? 'unknown'}"`,
          'token_type_mismatch',
          401,
        );
      }

      if (options?.nonce) {
        const tokenNonce = typeof payload.nonce === 'string' ? payload.nonce : '';
        if (!tokenNonce || !constantTimeEqual(tokenNonce, options.nonce)) {
          throw new NidTokenError('nid: id_token nonce mismatch', 'nonce_mismatch', 401);
        }
      }

      if (options?.accessToken) {
        const tokenAtHash = typeof payload.at_hash === 'string' ? payload.at_hash : '';
        const expectedAtHash = await computeAtHash(options.accessToken);
        if (!tokenAtHash || !constantTimeEqual(tokenAtHash, expectedAtHash)) {
          throw new NidTokenError('nid: id_token at_hash mismatch', 'at_hash_mismatch', 401);
        }
      }

      return session;
    },

    async verifyLogoutToken(logoutToken: string): Promise<LogoutClaims> {
      const payload = await verifyRaw(logoutToken, false);
      const claims = payload as NidClaims;

      if ('nonce' in claims && claims.nonce !== undefined) {
        throw new NidTokenError('nid: logout_token must not contain nonce claim');
      }

      const events = claims.events;
      if (!events || typeof events !== 'object' || Array.isArray(events)) {
        throw new NidTokenError('nid: logout_token missing events object');
      }
      if (!(BACKCHANNEL_LOGOUT_EVENT in events)) {
        throw new NidTokenError('nid: logout_token missing backchannel-logout event');
      }

      const jti = typeof claims.jti === 'string' ? claims.jti : '';
      if (!jti) {
        throw new NidTokenError('nid: logout_token missing jti claim');
      }

      const sub = typeof claims.sub === 'string' ? claims.sub : undefined;
      const sid = typeof claims.sid === 'string' ? claims.sid : undefined;
      if (!sub && !sid) {
        throw new NidTokenError('nid: logout_token requires sub or sid claim');
      }

      return {
        iss: String(claims.iss ?? ''),
        sub,
        aud: claims.aud,
        sid,
        jti,
        iat: typeof claims.iat === 'number' ? claims.iat : undefined,
        events: events as Record<string, unknown>,
        claims,
      };
    },
  };
}
