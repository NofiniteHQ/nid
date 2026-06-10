"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.GET = void 0;
const nid_nextjs_1 = require("@nofinite/nid-nextjs");
const nid_node_1 = require("@nofinite/nid-node");
const client = (0, nid_node_1.createNofiniteClient)({
    clientId: process.env.NOFINITE_CLIENT_ID,
    clientSecret: process.env.NOFINITE_CLIENT_SECRET,
    redirectUri: process.env.NOFINITE_REDIRECT_URI,
    idpUrl: process.env.NOFINITE_IDP_URL,
});
exports.GET = (0, nid_nextjs_1.handleAuth)(client);
//# sourceMappingURL=route.js.map