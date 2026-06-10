import { JwtPayload } from 'jsonwebtoken';
/**
 * Configuration options for the Nofinite client.
 */
export interface NidConfig {
    /** The OAuth2/OIDC Client ID provided by Nofinite. */
    clientId: string;
    /** The OAuth2/OIDC Client Secret. Required for confidential clients (server-side). */
    clientSecret?: string;
    /** The registered redirect URI for handling the authorization callback. */
    redirectUri?: string;
    /** Optional strict tenant requirement. If set, tokens must match this tenant ID. */
    tenantId?: string;
    /** Optional override for the Identity Provider URL. Defaults to https://nofinite.com. */
    idpUrl?: string;
    /** Optional custom fetch implementation (useful for proxies or custom HTTP agents in enterprise environments). */
    fetch?: typeof fetch;
    /** Optional timeout in milliseconds for all HTTP requests. Defaults to 10000ms. */
    timeout?: number;
}
/**
 * Represents the authenticated user's session data extracted from the verified JWT.
 */
export interface NidSession extends JwtPayload {
    sub: string;
    tid?: string;
    email?: string;
}
/**
 * Standard Token Set returned from token exchange endpoints.
 */
export interface TokenSet {
    access_token: string;
    id_token: string;
    refresh_token?: string;
    expires_in: number;
    token_type: string;
}
/**
 * Standard UserInfo profile from the Identity Provider.
 */
export interface UserInfo {
    sub: string;
    name?: string;
    email?: string;
    tid?: string;
}
//# sourceMappingURL=types.d.ts.map