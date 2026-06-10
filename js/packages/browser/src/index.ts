import { generateCodeVerifier, generateCodeChallenge } from './pkce.js';

/**
 * Configuration options for the Nid Browser client.
 */
export interface NidJSConfig {
    /** The OAuth2/OIDC Client ID provided by Nofinite. */
    clientId: string;
    /** Optional override for the Identity Provider URL. Defaults to http://localhost:8080. */
    idpUrl?: string;
    /** The registered redirect URI for handling the authorization callback. Defaults to window.location.origin. */
    redirectUri?: string;
    /** Optional custom fetch implementation. */
    fetch?: typeof fetch;
    /** Optional timeout in milliseconds for all HTTP requests. Defaults to 10000ms. */
    timeout?: number;
}

export interface TokenSet {
    access_token: string;
    id_token: string;
    refresh_token?: string;
    expires_in: number;
}

export interface UserInfo {
    sub: string;
    email?: string;
    name?: string;
    tid?: string;
}

export class NidJS {
    private config: Required<NidJSConfig>;

    constructor(config: NidJSConfig) {
        this.config = {
            idpUrl: 'http://localhost:8080',
            redirectUri: window.location?.origin || '',
            fetch: window.fetch.bind(window),
            timeout: 10000,
            ...config
        };
        this.config.idpUrl = this.config.idpUrl.replace(/\/$/, '');
    }

    private async doFetch(url: string, init?: RequestInit): Promise<Response> {
        const fetchImpl = this.config.fetch || window.fetch.bind(window);
        const timeout = this.config.timeout || 10000;

        const controller = new AbortController();
        const id = setTimeout(() => controller.abort(), timeout);

        try {
            const response = await fetchImpl(url, {
                ...init,
                signal: controller.signal
            });
            return response;
        } finally {
            clearTimeout(id);
        }
    }

    /**
     * Initiates the login flow using a popup window and exchanges the authorization code using PKCE.
     */
    public async loginWithPopup(): Promise<{ tokens: TokenSet, user: UserInfo }> {
        const verifier = generateCodeVerifier();
        const challenge = await generateCodeChallenge(verifier);
        const state = Math.random().toString(36).substring(2, 15);

        const authUrl = new URL(`${this.config.idpUrl}/authorize`);
        authUrl.searchParams.append('client_id', this.config.clientId);
        authUrl.searchParams.append('response_type', 'code');
        authUrl.searchParams.append('response_mode', 'web_message');
        authUrl.searchParams.append('redirect_uri', this.config.redirectUri);
        authUrl.searchParams.append('code_challenge', challenge);
        authUrl.searchParams.append('code_challenge_method', 'S256');
        authUrl.searchParams.append('state', state);
        authUrl.searchParams.append('scope', 'openid profile email');

        const width = 500;
        const height = 600;
        const left = window.screenX + (window.outerWidth - width) / 2;
        const top = window.screenY + (window.outerHeight - height) / 2;

        const popup = window.open(
            authUrl.toString(),
            'Nofinite Auth',
            `width=${width},height=${height},left=${left},top=${top}`
        );

        if (!popup) {
            throw new Error('nid: Popup blocked by browser');
        }

        const code = await new Promise<string>((resolve, reject) => {
            const listener = (event: MessageEvent) => {
                const originUrl = new URL(this.config.idpUrl);
                if (event.origin !== originUrl.origin) return;

                if (event.data?.type === 'nofinite_auth_response') {
                    if (event.data.state !== state) {
                        reject(new Error('nid: state mismatch'));
                    } else {
                        resolve(event.data.code);
                    }
                    window.removeEventListener('message', listener);
                }
            };

            window.addEventListener('message', listener);

            const timer = setInterval(() => {
                if (popup.closed) {
                    clearInterval(timer);
                    window.removeEventListener('message', listener);
                    reject(new Error('nid: popup closed by user'));
                }
            }, 500);
        });

        // Exchange code using Public Client standard (No client_secret)
        const body = new URLSearchParams({
            grant_type: 'authorization_code',
            client_id: this.config.clientId,
            code: code,
            redirect_uri: this.config.redirectUri,
            code_verifier: verifier
        });

        const tokenRes = await this.doFetch(`${this.config.idpUrl}/token`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: body.toString()
        });

        if (!tokenRes.ok) {
            throw new Error(`nid: token exchange failed ${await tokenRes.text()}`);
        }

        const tokens: TokenSet = await tokenRes.json();

        const userRes = await this.doFetch(`${this.config.idpUrl}/userinfo`, {
            headers: { 'Authorization': `Bearer ${tokens.access_token}` }
        });

        if (!userRes.ok) {
            throw new Error('nid: userinfo fetch failed');
        }

        const user: UserInfo = await userRes.json();

        return { tokens, user };
    }
}
