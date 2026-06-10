"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.createRequireAuth = createRequireAuth;
/**
 * Creates an Express middleware that requires a valid Nofinite Bearer token.
 *
 * @param client The configured NidClient instance.
 * @returns An Express middleware function.
 */
function createRequireAuth(client) {
    return async (req, res, next) => {
        const authHeader = req.headers.authorization;
        if (!authHeader || !authHeader.toLowerCase().startsWith('bearer ')) {
            res.status(401).json({ error: 'nid: missing or invalid authorization header' });
            return;
        }
        const token = authHeader.split(' ')[1];
        if (!token) {
            res.status(401).json({ error: 'Missing or invalid token format' });
            return;
        }
        try {
            const session = await client.verifyToken(token);
            req.nidSession = session;
            next();
        }
        catch (err) {
            res.status(401).json({ error: err.message });
        }
    };
}
//# sourceMappingURL=middleware.js.map