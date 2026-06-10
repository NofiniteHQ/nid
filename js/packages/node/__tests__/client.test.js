"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const vitest_1 = require("vitest");
const client_1 = require("../src/core/client");
(0, vitest_1.describe)('NidClient', () => {
    const config = {
        clientId: 'test-client-id',
        clientSecret: 'test-secret',
        idpUrl: 'https://test-idp.nofinite.com'
    };
    let client;
    (0, vitest_1.beforeEach)(() => {
        client = new client_1.NidClient(config);
        global.fetch = vitest_1.vi.fn();
    });
    (0, vitest_1.it)('should initialize with a client ID', () => {
        (0, vitest_1.expect)(client).toBeDefined();
    });
    (0, vitest_1.describe)('constructor', () => {
        (0, vitest_1.it)('throws if clientId is missing', () => {
            (0, vitest_1.expect)(() => new client_1.NidClient({})).toThrow('nid: clientId is required');
        });
    });
    (0, vitest_1.it)('should generate correct auth URL', () => {
        const url = client.getAuthUrl({ state: 'xyz', codeChallenge: 'abc' });
        (0, vitest_1.expect)(url).toContain('client_id=test-client-id');
        (0, vitest_1.expect)(url).toContain('state=xyz');
        (0, vitest_1.expect)(url).toContain('code_challenge=abc');
    });
    (0, vitest_1.it)('should exchange code successfully', async () => {
        const mockResponse = {
            ok: true,
            json: async () => ({ access_token: 'access123', id_token: 'id123', expires_in: 3600, token_type: 'Bearer' })
        };
        global.fetch.mockResolvedValueOnce(mockResponse);
        const tokens = await client.exchangeCode('code123', 'verifier123');
        (0, vitest_1.expect)(tokens.access_token).toBe('access123');
        // Check if fetch was called with correct arguments
        (0, vitest_1.expect)(global.fetch).toHaveBeenCalledWith('https://test-idp.nofinite.com/token', vitest_1.expect.objectContaining({
            method: 'POST',
            body: vitest_1.expect.stringContaining('grant_type=authorization_code')
        }));
    });
    (0, vitest_1.it)('throws on non-ok response', async () => {
        global.fetch = vitest_1.vi.fn().mockResolvedValue({
            ok: false,
            status: 400
        });
        await (0, vitest_1.expect)(client.exchangeCode('code123')).rejects.toThrow('nid: token exchange failed with status 400');
    });
});
//# sourceMappingURL=client.test.js.map