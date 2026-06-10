"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.createAuthMiddleware = createAuthMiddleware;
const server_1 = require("next/server");
function createAuthMiddleware(client) {
    return function authMiddleware(handler) {
        return async (req) => {
            const authHeader = req.headers.get('authorization');
            if (!authHeader || !authHeader.toLowerCase().startsWith('bearer ')) {
                return new server_1.NextResponse(JSON.stringify({ error: 'nid: missing or invalid authorization header' }), {
                    status: 401,
                    headers: { 'Content-Type': 'application/json' },
                });
            }
            const token = authHeader.split(' ')[1];
            try {
                const session = await client.verifyToken(token);
                const response = await handler(req, session);
                return response || server_1.NextResponse.next();
            }
            catch (err) {
                return new server_1.NextResponse(JSON.stringify({ error: err.message }), {
                    status: 401,
                    headers: { 'Content-Type': 'application/json' },
                });
            }
        };
    };
}
//# sourceMappingURL=middleware.js.map