"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.config = void 0;
const nid_nextjs_1 = require("@nofinite/nid-nextjs");
const nid_node_1 = require("@nofinite/nid-node");
const client = (0, nid_node_1.createNofiniteClient)({
    clientId: process.env.NOFINITE_CLIENT_ID,
    idpUrl: process.env.NOFINITE_IDP_URL,
});
exports.default = (0, nid_nextjs_1.createAuthMiddleware)(client);
exports.config = {
    matcher: ['/dashboard/:path*'],
};
//# sourceMappingURL=middleware.js.map