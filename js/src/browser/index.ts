import { DEFAULT_TIMEOUT_MS } from '../core/constants.js';
import {
  constantTimeEqual,
  generateNonce,
  generatePKCE,
  generateState,
} from '../core/crypto.js';
import { NidAuthError, NidConfigError, NidOAuthError } from '../core/errors.js';
import type { NidSession, TokenSet, UserInfo } from '../core/types.js';
import {
  createTimeoutFetch,
  createTokenVerifier,
  normalizeIdpUrl,
  type TokenVerifier,
} from '../core/verify.js';

export interface NidBrowserConfig {
  clientId: string;
  idpUrl?: string;
  redirectUri?: string;
  scopes?: string[];
  fetch?: typeof fetch;
  timeoutMs?: number;
  verifyIdToken?: boolean;
}

export interface BrowserRedirectOptions {
  scopes?: string[];
  extraParams?: Record<string, string>;
}

export interface BrowserPopupOptions {
  scopes?: string[];
  timeoutMs?: number;
  extraParams?: Record<string, string>;
}

interface StoredTransaction {
  state: string;
  nonce: string;
  codeVerifier: string;
  createdAt: number;
}

const TX_STORAGE_PREFIX = 'nid:pkce:tx:';
const TX_TTL_MS = 10 * 60 * 1000;

/**
 * Memory-only token store for SPAs.
 * Refresh tokens MUST NEVER be written to localStorage; for confidential web apps,
 * prefer the HTTP-only encrypted BFF session handler in `@nofinite/nid/next`.
 */
export class InMemoryTokenStore {
  private tokens: TokenSet | null = null;

  public getTokens(): TokenSet | null {
    return this.tokens ? { ...this.tokens } : null;
  }

  public getAccessToken(): string | null {
    return this.tokens?.access_token ?? null;
  }

  public setTokens(tokens: TokenSet): void {
    this.tokens = { ...tokens };
  }

  public clear(): void {
    this.tokens = null;
  }
}

export class NidBrowserClient {
  public readonly idpUrl: string;
  private readonly clientId: string;
  private readonly redirectUri: string;
  private readonly defaultScopes: string[];
  private readonly fetchImpl: typeof fetch;
  private readonly verifyIdTokenFlag: boolean;
  private readonly verifier: TokenVerifier;
  public readonly tokenStore: InMemoryTokenStore;

  constructor(config: NidBrowserConfig) {
    if (!config.clientId || !config.clientId.trim()) {
      throw new NidConfigError('nid: clientId is required');
    }
    this.clientId = config.clientId.trim();
    this.idpUrl = normalizeIdpUrl(config.idpUrl);
    this.redirectUri =
      config.redirectUri ??
      (typeof window !== 'undefined' && window.location ? window.location.origin : '');
    if (!this.redirectUri) {
      throw new NidConfigError('nid: redirectUri is required outside browser window contexts');
    }
    this.defaultScopes = config.scopes?.length ? config.scopes : ['openid', 'profile', 'email'];
    this.fetchImpl = createTimeoutFetch(config.fetch, config.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    this.verifyIdTokenFlag = config.verifyIdToken ?? true;
    this.verifier = createTokenVerifier({
      clientId: this.clientId,
      idpUrl: this.idpUrl,
      fetch: this.fetchImpl,
      timeoutMs: config.timeoutMs,
    });
    this.tokenStore = new InMemoryTokenStore();
  }

  /**
   * Starts a full-page OAuth 2.1 + PKCE S256 redirect flow using CSPRNG state and nonce
   * persisted ephemerally in sessionStorage (never localStorage).
   */
  public async loginWithRedirect(options?: BrowserRedirectOptions): Promise<string> {
    if (typeof window === 'undefined' || !window.sessionStorage) {
      throw new NidConfigError('nid: window.sessionStorage is required for redirect flow');
    }

    const { codeVerifier, codeChallenge } = await generatePKCE();
    const state = generateState();
    const nonce = generateNonce();

    const tx: StoredTransaction = {
      state,
      nonce,
      codeVerifier,
      createdAt: Date.now(),
    };
    window.sessionStorage.setItem(`${TX_STORAGE_PREFIX}${state}`, JSON.stringify(tx));

    const authUrl = this.buildAuthorizeUrl({
      state,
      nonce,
      codeChallenge,
      scopes: options?.scopes,
      extraParams: options?.extraParams,
    });
    window.location.assign(authUrl);
    return authUrl;
  }

  /**
   * Completes a redirect callback, validating CSPRNG state, exchanging the authorization code
   * with PKCE S256, and verifying the ID token signature, nonce, and at_hash.
   */
  public async handleRedirectCallback(
    callbackUrl?: string,
  ): Promise<{ tokens: TokenSet; session?: NidSession; user: UserInfo }> {
    if (typeof window === 'undefined' || !window.sessionStorage) {
      throw new NidConfigError('nid: window.sessionStorage is required for redirect callback');
    }

    const currentUrl = new URL(callbackUrl ?? window.location.href);
    const oauthErr = currentUrl.searchParams.get('error');
    if (oauthErr) {
      throw new NidOAuthError(oauthErr, currentUrl.searchParams.get('error_description') ?? undefined, 400);
    }

    const code = currentUrl.searchParams.get('code');
    const state = currentUrl.searchParams.get('state');
    if (!code || !state) {
      throw new NidAuthError('nid: missing code or state in callback URL', 'invalid_callback', 400);
    }

    const storageKey = `${TX_STORAGE_PREFIX}${state}`;
    const rawTx = window.sessionStorage.getItem(storageKey);
    window.sessionStorage.removeItem(storageKey);
    if (!rawTx) {
      throw new NidAuthError('nid: invalid or expired OAuth state', 'state_mismatch', 400);
    }

    let tx: StoredTransaction;
    try {
      tx = JSON.parse(rawTx) as StoredTransaction;
    } catch {
      throw new NidAuthError('nid: corrupted OAuth transaction state', 'state_mismatch', 400);
    }

    if (!constantTimeEqual(tx.state, state) || Date.now() - tx.createdAt > TX_TTL_MS) {
      throw new NidAuthError('nid: state verification failed or expired', 'state_mismatch', 400);
    }

    const tokens = await this.exchangeCode(code, tx.codeVerifier);
    let session: NidSession | undefined;
    if (this.verifyIdTokenFlag && tokens.id_token) {
      session = await this.verifier.verifyIDToken(tokens.id_token, {
        nonce: tx.nonce,
        accessToken: tokens.access_token,
      });
    }

    this.tokenStore.setTokens(tokens);
    const user = await this.getUserInfo(tokens.access_token);
    return { tokens, session, user };
  }

  /**
   * Initiates an OAuth 2.1 + PKCE S256 login flow in a popup window.
   * For first-party apps (`nofinite.com`, `learn.nofinite.com`), prefer `@nofinite/nid/next` BFF cookies.
   */
  public async loginWithPopup(
    options?: BrowserPopupOptions,
  ): Promise<{ tokens: TokenSet; session?: NidSession; user: UserInfo }> {
    if (typeof window === 'undefined') {
      throw new NidConfigError('nid: loginWithPopup requires a browser window');
    }

    const { codeVerifier, codeChallenge } = await generatePKCE();
    const state = generateState();
    const nonce = generateNonce();

    const authUrl = this.buildAuthorizeUrl({
      state,
      nonce,
      codeChallenge,
      responseMode: 'web_message',
      scopes: options?.scopes,
      extraParams: options?.extraParams,
    });

    const width = 500;
    const height = 600;
    const left = window.screenX + (window.outerWidth - width) / 2;
    const top = window.screenY + (window.outerHeight - height) / 2;

    const popup = window.open(
      authUrl,
      'Nofinite Auth',
      `width=${width},height=${height},left=${left},top=${top}`,
    );
    if (!popup) {
      throw new NidAuthError('nid: popup blocked by browser', 'popup_blocked', 400);
    }

    const expectedOrigin = new URL(this.idpUrl).origin;
    const timeoutMs = options?.timeoutMs ?? 120_000;

    const code = await new Promise<string>((resolve, reject) => {
      let settled = false;
      let pollTimer: ReturnType<typeof setInterval> | undefined;
      let timeoutTimer: ReturnType<typeof setTimeout> | undefined;

      const cleanup = () => {
        window.removeEventListener('message', listener);
        if (pollTimer !== undefined) {
          clearInterval(pollTimer);
          pollTimer = undefined;
        }
        if (timeoutTimer !== undefined) {
          clearTimeout(timeoutTimer);
          timeoutTimer = undefined;
        }
      };

      const finishError = (err: Error) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      };

      const listener = (event: MessageEvent) => {
        if (event.origin !== expectedOrigin || event.source !== popup) {
          return;
        }
        const data = event.data as
          | { type?: string; code?: string; state?: string; error?: string; error_description?: string }
          | undefined;
        if (!data || data.type !== 'authorization_response') {
          return;
        }

        if (data.error) {
          popup.close();
          finishError(new NidOAuthError(data.error, data.error_description, 400));
          return;
        }

        if (!data.state || !constantTimeEqual(data.state, state)) {
          popup.close();
          finishError(new NidAuthError('nid: state mismatch in authorization response', 'state_mismatch', 400));
          return;
        }

        if (!data.code) {
          popup.close();
          finishError(new NidAuthError('nid: missing authorization code', 'invalid_response', 400));
          return;
        }

        settled = true;
        cleanup();
        popup.close();
        resolve(data.code);
      };

      window.addEventListener('message', listener);

      pollTimer = setInterval(() => {
        if (popup.closed) {
          finishError(new NidAuthError('nid: login popup closed by user', 'popup_closed', 400));
        }
      }, 400);

      timeoutTimer = setTimeout(() => {
        popup.close();
        finishError(new NidAuthError('nid: login popup timed out', 'popup_timeout', 408));
      }, timeoutMs);
    });

    const tokens = await this.exchangeCode(code, codeVerifier);
    let session: NidSession | undefined;
    if (this.verifyIdTokenFlag && tokens.id_token) {
      session = await this.verifier.verifyIDToken(tokens.id_token, {
        nonce,
        accessToken: tokens.access_token,
      });
    }

    this.tokenStore.setTokens(tokens);
    const user = await this.getUserInfo(tokens.access_token);
    return { tokens, session, user };
  }

  public async getUserInfo(accessToken: string): Promise<UserInfo> {
    const res = await this.fetchImpl(`${this.idpUrl}/userinfo`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/json',
      },
    });
    if (!res.ok) {
      throw new NidAuthError(`nid: failed to fetch userinfo (status ${res.status})`, 'userinfo_failed', res.status);
    }
    return (await res.json()) as UserInfo;
  }

  private async exchangeCode(code: string, codeVerifier: string): Promise<TokenSet> {
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: this.clientId,
      code,
      redirect_uri: this.redirectUri,
      code_verifier: codeVerifier,
    });

    const res = await this.fetchImpl(`${this.idpUrl}/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: body.toString(),
    });

    if (!res.ok) {
      let errPayload: { error?: string; error_description?: string } | null = null;
      try {
        errPayload = (await res.json()) as { error?: string; error_description?: string };
      } catch {
        errPayload = null;
      }
      throw new NidOAuthError(
        errPayload?.error || 'token_exchange_failed',
        errPayload?.error_description,
        res.status,
      );
    }

    return (await res.json()) as TokenSet;
  }

  private buildAuthorizeUrl(params: {
    state: string;
    nonce: string;
    codeChallenge: string;
    responseMode?: string;
    scopes?: string[];
    extraParams?: Record<string, string>;
  }): string {
    const url = new URL(`${this.idpUrl}/authorize`);
    url.searchParams.set('client_id', this.clientId);
    url.searchParams.set('response_type', 'code');
    if (params.responseMode) {
      url.searchParams.set('response_mode', params.responseMode);
    }
    url.searchParams.set('redirect_uri', this.redirectUri);
    url.searchParams.set('code_challenge', params.codeChallenge);
    url.searchParams.set('code_challenge_method', 'S256');
    url.searchParams.set('state', params.state);
    url.searchParams.set('nonce', params.nonce);
    url.searchParams.set('scope', (params.scopes ?? this.defaultScopes).join(' '));

    if (params.extraParams) {
      for (const [k, v] of Object.entries(params.extraParams)) {
        if (k && v) {
          url.searchParams.set(k, v);
        }
      }
    }

    return url.toString();
  }
}

export type { NidBrowserConfig as NidJSConfig };
export { NidBrowserClient as NidJS };
export * from '../core/index.js';
