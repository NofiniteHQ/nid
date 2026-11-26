import { SignJWT } from 'jose';
import {
  DEFAULT_TIMEOUT_MS,
  JWT_BEARER_ASSERTION_TYPE,
} from '../core/constants.js';
import { generateNonce } from '../core/crypto.js';
import { NidConfigError, NidOAuthError } from '../core/errors.js';
import type {
  AuthUrlOptions,
  LogoutClaims,
  LogoutOptions,
  NidConfig,
  NidSession,
  OIDCMetadata,
  TokenAuthMethod,
  TokenSet,
  UserInfo,
  VerifyIDTokenOptions,
} from '../core/types.js';
import {
  createTimeoutFetch,
  createTokenVerifier,
  normalizeIdpUrl,
  type TokenVerifier,
} from '../core/verify.js';

export class NidClient {
  public readonly idpUrl: string;
  private readonly config: NidConfig;
  private readonly authMethod: TokenAuthMethod;
  private readonly fetchImpl: typeof fetch;
  private readonly verifier: TokenVerifier;

  constructor(config: NidConfig) {
    if (!config.clientId || !config.clientId.trim()) {
      throw new NidConfigError('nid: clientId is required');
    }

    this.idpUrl = normalizeIdpUrl(config.idpUrl);
    this.config = { ...config, idpUrl: this.idpUrl };

    const authMethod: TokenAuthMethod =
      config.tokenAuthMethod ?? (config.clientSecret ? 'client_secret_basic' : 'none');

    if (authMethod === 'client_secret_basic' || authMethod === 'client_secret_post') {
      if (!config.clientSecret) {
        throw new NidConfigError(`nid: clientSecret is required for ${authMethod}`);
      }
    } else if (authMethod === 'private_key_jwt') {
      if (!config.privateKey) {
        throw new NidConfigError('nid: privateKey is required for private_key_jwt');
      }
    } else if (authMethod !== 'none') {
      throw new NidConfigError(`nid: unsupported tokenAuthMethod "${String(authMethod)}"`);
    }

    this.authMethod = authMethod;
    this.fetchImpl = createTimeoutFetch(config.fetch, config.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    this.verifier = createTokenVerifier({
      clientId: config.clientId,
      idpUrl: this.idpUrl,
      tenantId: config.tenantId,
      clockToleranceSeconds: config.clockToleranceSeconds,
      fetch: this.fetchImpl,
      timeoutMs: config.timeoutMs,
    });
  }

  public getAuthUrl(options: AuthUrlOptions): string {
    if (!options.state || !options.state.trim()) {
      throw new NidConfigError('nid: non-empty state is required');
    }

    const url = new URL(`${this.idpUrl}/authorize`);
    url.searchParams.set('client_id', this.config.clientId);
    url.searchParams.set('response_type', 'code');
    if (this.config.redirectUri) {
      url.searchParams.set('redirect_uri', this.config.redirectUri);
    }
    url.searchParams.set('state', options.state);

    if (options.nonce) {
      url.searchParams.set('nonce', options.nonce);
    }
    if (options.codeChallenge) {
      url.searchParams.set('code_challenge', options.codeChallenge);
      url.searchParams.set('code_challenge_method', options.codeChallengeMethod ?? 'S256');
    }

    const scopes = options.scopes?.length ? options.scopes : ['openid', 'profile', 'email'];
    url.searchParams.set('scope', scopes.join(' '));

    if (options.extraParams) {
      for (const [k, v] of Object.entries(options.extraParams)) {
        if (k && v) {
          url.searchParams.set(k, v);
        }
      }
    }

    return url.toString();
  }

  public async exchangeCode(code: string, codeVerifier?: string): Promise<TokenSet> {
    if (!code) {
      throw new NidConfigError('nid: authorization code is required');
    }

    const form = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
    });
    if (this.config.redirectUri) {
      form.set('redirect_uri', this.config.redirectUri);
    }
    if (codeVerifier) {
      form.set('code_verifier', codeVerifier);
    }

    return (await this.postAuthenticatedForm('/token', form)) as TokenSet;
  }

  public async exchangeRefreshToken(refreshToken: string): Promise<TokenSet> {
    if (!refreshToken) {
      throw new NidConfigError('nid: refreshToken is required');
    }

    const form = new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
    });

    return (await this.postAuthenticatedForm('/token', form)) as TokenSet;
  }

  public async revokeToken(token: string): Promise<void> {
    if (!token) {
      throw new NidConfigError('nid: token is required');
    }
    const form = new URLSearchParams({ token });
    await this.postAuthenticatedForm('/revoke', form, true);
  }

  public async getUserInfo(accessToken: string): Promise<UserInfo> {
    const res = await this.fetchImpl(`${this.idpUrl}/userinfo`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/json',
      },
    });
    return (await this.parseResponse(res)) as UserInfo;
  }

  public async discover(): Promise<OIDCMetadata> {
    const res = await this.fetchImpl(`${this.idpUrl}/.well-known/openid-configuration`, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
      },
    });
    return (await this.parseResponse(res)) as OIDCMetadata;
  }

  public getLogoutUrl(options?: LogoutOptions): string {
    const url = new URL(`${this.idpUrl}/logout`);
    if (options?.idTokenHint) {
      url.searchParams.set('id_token_hint', options.idTokenHint);
    }
    if (options?.postLogoutRedirectUri) {
      url.searchParams.set('post_logout_redirect_uri', options.postLogoutRedirectUri);
    }
    if (options?.state) {
      url.searchParams.set('state', options.state);
    }
    return url.toString();
  }

  public verifyToken(token: string): Promise<NidSession> {
    return this.verifier.verifyToken(token);
  }

  public verifyAccessToken(token: string): Promise<NidSession> {
    return this.verifier.verifyAccessToken(token);
  }

  public verifyIDToken(idToken: string, options?: VerifyIDTokenOptions): Promise<NidSession> {
    return this.verifier.verifyIDToken(idToken, options);
  }

  public verifyLogoutToken(logoutToken: string): Promise<LogoutClaims> {
    return this.verifier.verifyLogoutToken(logoutToken);
  }

  private async postAuthenticatedForm(
    path: string,
    form: URLSearchParams,
    allowEmpty = false,
  ): Promise<unknown> {
    const endpointUrl = `${this.idpUrl}${path}`;
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    };

    if (this.authMethod === 'client_secret_basic') {
      const credentials = btoa(`${this.config.clientId}:${this.config.clientSecret ?? ''}`);
      headers.Authorization = `Basic ${credentials}`;
    } else if (this.authMethod === 'client_secret_post') {
      form.set('client_id', this.config.clientId);
      form.set('client_secret', this.config.clientSecret ?? '');
    } else if (this.authMethod === 'private_key_jwt') {
      const assertion = await this.buildClientAssertion(endpointUrl);
      form.set('client_id', this.config.clientId);
      form.set('client_assertion_type', JWT_BEARER_ASSERTION_TYPE);
      form.set('client_assertion', assertion);
    } else {
      form.set('client_id', this.config.clientId);
    }

    const res = await this.fetchImpl(endpointUrl, {
      method: 'POST',
      headers,
      body: form.toString(),
    });

    if (allowEmpty && res.ok) {
      const text = await res.text();
      return text ? JSON.parse(text) : undefined;
    }

    return this.parseResponse(res);
  }

  private async parseResponse(res: Response): Promise<unknown> {
    const text = await res.text();
    let parsed: unknown = undefined;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = undefined;
      }
    }

    if (!res.ok) {
      const errObj = parsed as { error?: string; error_description?: string } | undefined;
      throw new NidOAuthError(
        errObj?.error || 'request_failed',
        errObj?.error_description,
        res.status,
      );
    }

    return parsed;
  }

  private async buildClientAssertion(audience: string): Promise<string> {
    const alg = this.config.clientAssertionAlg ?? 'RS256';
    const header: { alg: string; kid?: string } = { alg };
    if (this.config.keyId) {
      header.kid = this.config.keyId;
    }

    return new SignJWT({})
      .setProtectedHeader(header)
      .setIssuer(this.config.clientId)
      .setSubject(this.config.clientId)
      .setAudience(audience)
      .setIssuedAt()
      .setExpirationTime('2m')
      .setJti(generateNonce())
      .sign(this.config.privateKey!);
  }
}

export function createNidClient(config: NidConfig): NidClient {
  return new NidClient(config);
}

export * from '../core/index.js';
