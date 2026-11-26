import express from 'express';
import { createNidClient, generateNonce, generatePKCE, generateState } from '@nofinite/nid/node';
import {
  createRequireAuth,
  requireScopes,
  type NidAuthenticatedRequest,
} from '@nofinite/nid/express';

const client = createNidClient({
  clientId: process.env.NID_CLIENT_ID ?? '',
  clientSecret: process.env.NID_CLIENT_SECRET ?? '',
  redirectUri: process.env.NID_REDIRECT_URI ?? 'http://localhost:3000/callback',
  idpUrl: process.env.NID_IDP_URL, // Defaults to https://auth.nofinite.com
});

const app = express();

app.get('/login', async (_req, res) => {
  const { codeVerifier, codeChallenge } = await generatePKCE();
  const state = generateState();
  const nonce = generateNonce();

  // Persist { state, nonce, codeVerifier } inside an HttpOnly signed/encrypted cookie
  res.cookie('nid_tx', JSON.stringify({ state, nonce, codeVerifier }), {
    httpOnly: true,
    sameSite: 'lax',
    maxAge: 600_000,
  });

  const authUrl = client.getAuthUrl({ state, nonce, codeChallenge });
  res.redirect(authUrl);
});

app.get(
  '/api/projects',
  createRequireAuth(client),
  requireScopes('read:projects'),
  (req, res) => {
    const session = (req as NidAuthenticatedRequest).nidSession!;
    res.json({ sub: session.sub, tid: session.tid, reg: session.reg });
  },
);

export default app;
