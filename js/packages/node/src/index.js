"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __exportStar = (this && this.__exportStar) || function(m, exports) {
    for (var p in m) if (p !== "default" && !Object.prototype.hasOwnProperty.call(exports, p)) __createBinding(exports, m, p);
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.NidClient = void 0;
exports.createNidClient = createNidClient;
const client_1 = require("./core/client");
Object.defineProperty(exports, "NidClient", { enumerable: true, get: function () { return client_1.NidClient; } });
const middleware_1 = require("./express/middleware");
__exportStar(require("./core/client"), exports);
__exportStar(require("./express/middleware"), exports);
__exportStar(require("./types"), exports);
__exportStar(require("./pkce"), exports);
function createNidClient(config) {
    const client = new client_1.NidClient(config);
    return {
        client,
        verifyToken: client.verifyToken.bind(client),
        express: {
            requireAuth: (0, middleware_1.createRequireAuth)(client),
        },
    };
}
//# sourceMappingURL=index.js.map