const express = require('express');
const { NofiniteClient, createRequireAuth, generatePKCE } = require('../');

const app = express();
const port = 3000;

// 1. Initialize the Client
const client = new NofiniteClient({
  clientId: process.env.NID_CLIENT_ID || 'your-client-id',
  clientSecret: process.env.NID_CLIENT_SECRET || 'your-client-secret',
  redirectUri: 'http://localhost:3000/callback',
  idpUrl: 'https://nofinite.com',
  // timeout: 5000 // Enterprise feature: custom timeout
});

// For demonstration, we'll store PKCE in memory (use a real session store in production)
const sessionStore = new Map();

// 2. Login Route
app.get('/login', async (req, res) => {
  const state = Math.random().toString(36).substring(7);
  const { code_verifier, code_challenge } = await generatePKCE();
  
  sessionStore.set(state, code_verifier);

  const authUrl = client.getAuthUrl({
    state,
    codeChallenge: code_challenge,
    codeChallengeMethod: 'S256'
  });

  res.redirect(authUrl);
});

// 3. Callback Route
app.get('/callback', async (req, res) => {
  const { code, state } = req.query;
  const verifier = sessionStore.get(state);

  if (!code || !verifier) {
    return res.status(400).send('Missing code or verifier');
  }

  try {
    const tokens = await client.exchangeCode(code, verifier);
    const session = await client.verifyToken(tokens.id_token);

    res.send(`Successfully authenticated as ${session.email || session.sub}`);
  } catch (err) {
    res.status(500).send(`Auth failed: ${err.message}`);
  }
});

// 4. Protected API Route
const requireAuth = createRequireAuth(client);

app.get('/api/protected', requireAuth, (req, res) => {
  res.json({
    message: 'This is a protected enterprise route',
    user: req.nofiniteSession
  });
});

app.listen(port, () => {
  console.log(`Nofinite Example App listening at http://localhost:${port}`);
});
