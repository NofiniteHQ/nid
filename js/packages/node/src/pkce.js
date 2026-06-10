"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.generatePKCE = generatePKCE;
const crypto_1 = __importDefault(require("crypto"));
function generatePKCE() {
    const verifier = crypto_1.default.randomBytes(32).toString('base64url');
    const challenge = crypto_1.default.createHash('sha256').update(verifier).digest('base64url');
    return { verifier, challenge };
}
//# sourceMappingURL=pkce.js.map