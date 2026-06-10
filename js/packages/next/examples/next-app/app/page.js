"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.default = Home;
const jsx_runtime_1 = require("react/jsx-runtime");
const nid_nextjs_1 = require("@nofinite/nid-nextjs");
const link_1 = __importDefault(require("next/link"));
async function Home() {
    const session = await (0, nid_nextjs_1.getAuthSession)();
    return ((0, jsx_runtime_1.jsxs)("main", { style: { padding: '2rem', fontFamily: 'sans-serif' }, children: [(0, jsx_runtime_1.jsx)("h1", { children: "Next.js Nofinite Example" }), !session ? ((0, jsx_runtime_1.jsx)(link_1.default, { href: "/api/auth/login", style: { padding: '10px', background: '#0070f3', color: 'white', textDecoration: 'none', borderRadius: '5px' }, children: "Login with Nofinite" })) : ((0, jsx_runtime_1.jsxs)("div", { children: [(0, jsx_runtime_1.jsxs)("h2", { children: ["Welcome, ", session.user.name || session.user.email] }), (0, jsx_runtime_1.jsx)("pre", { style: { background: '#eee', padding: '1rem', overflowX: 'auto' }, children: JSON.stringify(session.user, null, 2) }), (0, jsx_runtime_1.jsx)("br", {}), (0, jsx_runtime_1.jsx)(link_1.default, { href: "/api/auth/logout", style: { padding: '10px', background: '#e00', color: 'white', textDecoration: 'none', borderRadius: '5px' }, children: "Logout" })] }))] }));
}
//# sourceMappingURL=page.js.map