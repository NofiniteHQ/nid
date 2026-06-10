"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.getAuthSession = getAuthSession;
const headers_1 = require("next/headers");
/**
 * getAuthSession retrieves the session payload from the 'nid_session' cookie.
 * It is meant to be used inside React Server Components.
 */
async function getAuthSession() {
    const sessionCookie = (await (0, headers_1.cookies)()).get('nid_session');
    if (!sessionCookie || !sessionCookie.value) {
        return null;
    }
    try {
        const session = JSON.parse(sessionCookie.value);
        return session;
    }
    catch (err) {
        console.error('Failed to parse nofinite session', err);
        return null;
    }
}
//# sourceMappingURL=session.js.map