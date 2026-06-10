import { NidConfig, NidSession, TokenSet, UserInfo } from '../types';
export declare class NidClient {
    private config;
    private jwks;
    constructor(config: NidConfig);
    private doFetch;
    private getKey;
    /**
     * Generates the authorization URL to redirect the user to the Identity Provider.
     */
    getAuthUrl(options: {
        state: string;
        scopes?: string[];
        codeChallenge?: string;
        codeChallengeMethod?: string;
    }): string;
    /**
     * Exchanges an authorization code for an access token and ID token.
     */
    exchangeCode(code: string, codeVerifier?: string): Promise<TokenSet>;
    /**
     * Fetches the user info profile using the access token.
     */
    getUserInfo(accessToken: string): Promise<UserInfo>;
    /**
     * Exchanges a refresh token for a new set of tokens.
     */
    exchangeRefreshToken(refreshToken: string): Promise<TokenSet>;
    /**
     * Revokes the specified token at the Identity Provider.
     */
    revokeToken(token: string): Promise<void>;
    /**
     * Generates the URL to redirect the user for logging out.
     */
    getLogoutUrl(options?: {
        postLogoutRedirectUri?: string;
    }): string;
    /**
     * Verifies an ID Token locally using JWKS and validates standard claims.
     * Enforces RS256 algorithm to prevent algorithm confusion attacks.
     */
    verifyToken(token: string): Promise<NidSession>;
}
//# sourceMappingURL=client.d.ts.map