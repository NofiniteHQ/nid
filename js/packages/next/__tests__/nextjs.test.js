"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const vitest_1 = require("vitest");
const middleware_1 = require("../src/middleware");
(0, vitest_1.describe)('Next.js Middleware', () => {
    (0, vitest_1.it)('should create auth middleware successfully', () => {
        // Basic test to verify exports and structure
        const middleware = (0, middleware_1.createAuthMiddleware)({});
        (0, vitest_1.expect)(middleware).toBeDefined();
    });
});
//# sourceMappingURL=nextjs.test.js.map