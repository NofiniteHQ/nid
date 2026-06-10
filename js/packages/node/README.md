# @nofinite/nid-node

The official Node.js SDK for Nofinite Identity Provider. This package provides fully-typed utilities for handling OAuth 2.0 flows, robust token verification, and Express middleware.

## Installation

```bash
npm install @nofinite/nid-node
```

## Usage

### 1. Initialize the Client

```typescript
import { createNofiniteClient } from '@nofinite/nid-node';

export const nofinite = createNofiniteClient({
  clientId: process.env.NOFINITE_CLIENT_ID!,
  clientSecret: process.env.NOFINITE_CLIENT_SECRET!,
  redirectUri: 'http://localhost:3000/api/auth/callback',
});
```

### 2. OAuth Flow (Login & Callback)

Generate the login URL to redirect your users:
```typescript
app.get('/login', (req, res) => {
  const url = nofinite.client.getAuthUrl({ state: 'random_state_string' });
  res.redirect(url);
});
```

Handle the callback to exchange the authorization code:
```typescript
app.get('/api/auth/callback', async (req, res) => {
  const code = req.query.code as string;
  
  try {
    // 1. Exchange code for tokens
    const tokenSet = await nofinite.client.exchangeCode(code);
    
    // 2. Fetch User Profile
    const userInfo = await nofinite.client.getUserInfo(tokenSet.access_token);
    
    // 3. Optional: Verify the ID Token
    const session = await nofinite.verifyToken(tokenSet.id_token);
    
    res.json({ message: `Welcome ${userInfo.name}!`, session });
  } catch (error) {
    res.status(401).json({ error: 'Authentication failed' });
  }
});
```

### 3. Protect APIs (Express Middleware)

Easily protect your existing routes by validating the `Authorization: Bearer <token>` header:
```typescript
app.get('/api/protected', nofinite.express.requireAuth, (req, res) => {
  // `req.nofiniteSession` is securely injected after validation
  res.json({ user: req.nofiniteSession });
});
```
