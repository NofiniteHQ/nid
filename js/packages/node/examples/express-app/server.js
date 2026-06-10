import express from 'express';
import dotenv from 'dotenv';
import { createNofiniteClient, generatePKCE } from '@nofinite/nid-node';

dotenv.config();

const app = express();
app.use(express.json());

const nofinite = createNofiniteClient({
  clientId: process.env.NOFINITE_CLIENT_ID,
  clientSecret: process.env.NOFINITE_CLIENT_SECRET,
  redirectUri: process.env.NOFINITE_REDIRECT_URI,
  idpUrl: process.env.NOFINITE_IDP_URL,
});

app.get('/login', (req, res) => {
  const pkce = generatePKCE();
  
  // Store the verifier in a cookie (simplified for example)
  res.cookie('pkce_verifier', pkce.verifier, { httpOnly: true, path: '/' });

  const url = nofinite.client.getAuthUrl({ 
    state: 'random_secure_state',
    codeChallenge: pkce.challenge,
    codeChallengeMethod: 'S256'
  });
  
  res.redirect(url);
});

app.get('/callback', async (req, res) => {
  try {
    // Extract verifier from raw cookies
    const cookies = req.headers.cookie || '';
    const verifierMatch = cookies.match(/pkce_verifier=([^;]+)/);
    const verifier = verifierMatch ? verifierMatch[1] : undefined;

    const tokenSet = await nofinite.client.exchangeCode(req.query.code, verifier);
    const userInfo = await nofinite.client.getUserInfo(tokenSet.access_token);
    res.json({ message: 'Success', user: userInfo, tokens: tokenSet });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/protected', nofinite.express.requireAuth, (req, res) => {
  res.json({ message: 'You have accessed a protected route!', session: req.nofiniteSession });
});

app.listen(3000, () => console.log('Node Express app running on http://localhost:3000\nVisit http://localhost:3000/login'));
