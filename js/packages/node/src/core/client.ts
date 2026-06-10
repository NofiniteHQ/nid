import jwt from 'jsonwebtoken';
import jwksClient from 'jwks-rsa';
import { NidConfig, NidSession, TokenSet, UserInfo } from '../types';

export class NidClient {
  private config: NidConfig;
  private jwks: jwksClient.JwksClient;

  constructor(config: NidConfig) {
    if (!config.clientId) {
      throw new Error('nid: clientId is required');
    }

    this.config = {
      idpUrl: 'https://nofinite.com',
      ...config,
    };

    const idpUrl = this.config.idpUrl!.replace(/\/$/, '');
    
    this.jwks = jwksClient({
      jwksUri: `${idpUrl}/.well-known/jwks.json`,
      cache: true,
      rateLimit: true,
      jwksRequestsPerMinute: 10,
    });
  }

  private async doFetch(url: string, init?: RequestInit): Promise<Response> {
    const fetchImpl = this.config.fetch || globalThis.fetch;
    const timeout = this.config.timeout || 10000;

    const controller = new AbortController();
    const id = setTimeout(() => controller.abort(), timeout);

    try {
      const response = await fetchImpl(url, {
        ...init,
        signal: controller.signal as any,
      });
      return response;
    } finally {
      clearTimeout(id);
    }
  }

  private async getKey(header: jwt.JwtHeader): Promise<jwt.Secret> {
    if (!header.kid) {
      throw new Error('nid: missing kid in jwt header');
    }
    const key = await this.jwks.getSigningKey(header.kid);
    return key.getPublicKey();
  }

  /**
   * Generates the authorization URL to redirect the user to the Identity Provider.
   */
  public getAuthUrl(options: { state: string; scopes?: string[]; codeChallenge?: string; codeChallengeMethod?: string }): string {
    const idpUrl = this.config.idpUrl!.replace(/\/$/, '');
    const url = new URL(`${idpUrl}/authorize`);
    url.searchParams.append('client_id', this.config.clientId);
    url.searchParams.append('response_type', 'code');
    if (this.config.redirectUri) {
      url.searchParams.append('redirect_uri', this.config.redirectUri);
    }
    url.searchParams.append('state', options.state);
    
    if (options.codeChallenge) {
      url.searchParams.append('code_challenge', options.codeChallenge);
      url.searchParams.append('code_challenge_method', options.codeChallengeMethod || 'S256');
    }
    
    const scopes = options.scopes || ['openid', 'profile', 'email'];
    url.searchParams.append('scope', scopes.join(' '));
    
    return url.toString();
  }

  /**
   * Exchanges an authorization code for an access token and ID token.
   */
  public async exchangeCode(code: string, codeVerifier?: string): Promise<TokenSet> {
    if (!this.config.clientSecret) throw new Error('nid: clientSecret is required for code exchange');
    
    const idpUrl = this.config.idpUrl!.replace(/\/$/, '');
    
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: this.config.clientId,
      client_secret: this.config.clientSecret,
      code: code,
    });

    if (this.config.redirectUri) {
      body.append('redirect_uri', this.config.redirectUri);
    }
    
    if (codeVerifier) {
      body.append('code_verifier', codeVerifier);
    }

    const res = await this.doFetch(`${idpUrl}/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Accept': 'application/json',
      },
      body: body.toString(),
    });

    if (!res.ok) {
      throw new Error(`nid: token exchange failed with status ${res.status}`);
    }

    return (await res.json()) as TokenSet;
  }

  /**
   * Fetches the user info profile using the access token.
   */
  public async getUserInfo(accessToken: string): Promise<UserInfo> {
    const idpUrl = this.config.idpUrl!.replace(/\/$/, '');
    
    const res = await this.doFetch(`${idpUrl}/userinfo`, {
      method: 'GET',
      headers: {
        'Authorization': `Bearer ${accessToken}`,
        'Accept': 'application/json',
      },
    });

    if (!res.ok) {
      throw new Error(`nid: failed to fetch userinfo, status ${res.status}`);
    }

    return res.json() as Promise<UserInfo>;
  }

  /**
   * Exchanges a refresh token for a new set of tokens.
   */
  public async exchangeRefreshToken(refreshToken: string): Promise<TokenSet> {
    const idpUrl = this.config.idpUrl!.replace(/\/$/, '');
    
    const body = new URLSearchParams({
      grant_type: 'refresh_token',
      client_id: this.config.clientId,
      client_secret: this.config.clientSecret || '',
      refresh_token: refreshToken,
    });

    const res = await this.doFetch(`${idpUrl}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });

    if (!res.ok) throw new Error(`nid: failed to refresh token: ${await res.text()}`);
    return res.json() as Promise<TokenSet>;
  }

  /**
   * Revokes the specified token at the Identity Provider.
   */
  public async revokeToken(token: string): Promise<void> {
    const idpUrl = this.config.idpUrl!.replace(/\/$/, '');
    
    const body = new URLSearchParams({ token });
    const authHeader = 'Basic ' + Buffer.from(`${this.config.clientId}:${this.config.clientSecret || ''}`).toString('base64');

    const res = await this.doFetch(`${idpUrl}/revoke`, {
      method: 'POST',
      headers: { 
        'Content-Type': 'application/x-www-form-urlencoded',
        'Authorization': authHeader
      },
      body: body.toString(),
    });

    if (!res.ok) throw new Error(`nid: failed to revoke token: ${await res.text()}`);
  }

  /**
   * Generates the URL to redirect the user for logging out.
   */
  public getLogoutUrl(options?: { postLogoutRedirectUri?: string }): string {
    const idpUrl = this.config.idpUrl!.replace(/\/$/, '');
    const url = new URL(`${idpUrl}/logout`);
    
    if (options?.postLogoutRedirectUri) {
      url.searchParams.append('post_logout_redirect_uri', options.postLogoutRedirectUri);
    }
    
    return url.toString();
  }

  /**
   * Verifies an ID Token locally using JWKS and validates standard claims.
   * Enforces RS256 algorithm to prevent algorithm confusion attacks.
   */
  public async verifyToken(token: string): Promise<NidSession> {
    return new Promise((resolve, reject) => {
      jwt.verify(
        token,
        (header, cb) => {
          this.getKey(header).then((key) => cb(null, key)).catch(cb);
        },
        {
          audience: this.config.clientId,
          issuer: [this.config.idpUrl!, `${this.config.idpUrl!}/`],
          algorithms: ['RS256'],
        },
        (err, decoded) => {
          if (err) {
            return reject(new Error(`nid: token validation failed: ${err.message}`));
          }

          const session = decoded as NidSession;
          
          if (!session.sub) {
            return reject(new Error('nid: missing subject (sub) claim'));
          }

          if (this.config.tenantId && session.tid !== this.config.tenantId) {
            return reject(new Error('nid: strict tenant mismatch'));
          }

          resolve(session);
        }
      );
    });
  }
}
