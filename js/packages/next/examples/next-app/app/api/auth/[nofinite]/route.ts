import { handleAuth } from '@nofinite/nid-nextjs';
import { createNofiniteClient } from '@nofinite/nid-node';

const client = createNofiniteClient({
  clientId: process.env.NOFINITE_CLIENT_ID!,
  clientSecret: process.env.NOFINITE_CLIENT_SECRET!,
  redirectUri: process.env.NOFINITE_REDIRECT_URI!,
  idpUrl: process.env.NOFINITE_IDP_URL,
});

export const GET = handleAuth(client);
