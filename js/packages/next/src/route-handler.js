"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.handleAuth = handleAuth;
const server_1 = require("next/server");
const nid_node_1 = require("@nofinite/nid-node");
const headers_1 = require("next/headers");
function handleAuth(client, options) {
    return async function (req, { params }) {
        let action = '';
        if (Array.isArray(params.nofinite)) {
            action = params.nofinite[0] || '';
        }
        else if (typeof params.nofinite === 'string') {
            action = params.nofinite;
        }
        const baseUrl = options?.baseUrl || process.env.NEXT_PUBLIC_BASE_URL || req.nextUrl.origin;
        if (action === 'login') {
            const pkce = (0, nid_node_1.generatePKCE)();
            (await (0, headers_1.cookies)()).set('pkce_verifier', pkce.verifier, {
                httpOnly: true,
                secure: process.env.NODE_ENV === 'production',
                path: '/'
            });
            const url = client.getAuthUrl({
                state: 'random_state',
                codeChallenge: pkce.challenge,
                codeChallengeMethod: 'S256'
            });
            return server_1.NextResponse.redirect(url);
        }
        if (action === 'callback') {
            const searchParams = req.nextUrl.searchParams;
            const code = searchParams.get('code');
            const verifier = (await (0, headers_1.cookies)()).get('pkce_verifier')?.value;
            if (!code) {
                return server_1.NextResponse.json({ error: 'Missing code parameter' }, { status: 400 });
            }
            try {
                const tokenSet = await client.exchangeCode(code, verifier);
                const userInfo = await client.getUserInfo(tokenSet.access_token);
                // Save session in cookie (In production, you would encrypt this session payload)
                const sessionPayload = {
                    user: userInfo,
                    tokens: tokenSet
                };
                (await (0, headers_1.cookies)()).set('nid_session', JSON.stringify(sessionPayload), {
                    httpOnly: true,
                    secure: process.env.NODE_ENV === 'production',
                    maxAge: tokenSet.expires_in || 3600,
                    path: '/'
                });
                // Delete the PKCE verifier cookie since it's no longer needed
                (await (0, headers_1.cookies)()).delete('pkce_verifier');
                return server_1.NextResponse.redirect(`${baseUrl}/`);
            }
            catch (err) {
                return server_1.NextResponse.json({ error: 'Failed to exchange code: ' + err.message }, { status: 500 });
            }
        }
        if (action === 'logout') {
            const redirectUrl = client.getLogoutUrl({ postLogoutRedirectUri: baseUrl });
            (await (0, headers_1.cookies)()).delete('nid_session');
            return server_1.NextResponse.redirect(redirectUrl);
        }
        return server_1.NextResponse.json({ error: 'Invalid action' }, { status: 400 });
    };
}
//# sourceMappingURL=route-handler.js.map