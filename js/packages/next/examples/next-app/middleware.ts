import { createAuthMiddleware } from '@nofinite/nid-nextjs';
import { createNofiniteClient } from '@nofinite/nid-node';

const client = createNofiniteClient({
  clientId: process.env.NOFINITE_CLIENT_ID!,
  idpUrl: process.env.NOFINITE_IDP_URL,
});

export default createAuthMiddleware(client);

export const config = {
  matcher: ['/dashboard/:path*'],
};
