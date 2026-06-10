import { NextRequest, NextResponse } from 'next/server';
import { NidClient, NidSession } from '@nofinite/nid-node';

export function createAuthMiddleware(client: NidClient) {
  return function authMiddleware(
    handler: (req: NextRequest, session: NidSession) => Promise<NextResponse | void> | NextResponse | void
  ) {
    return async (req: NextRequest) => {
      const authHeader = req.headers.get('authorization');
      
      if (!authHeader || !authHeader.toLowerCase().startsWith('bearer ')) {
        return new NextResponse(JSON.stringify({ error: 'nid: missing or invalid authorization header' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      const token = authHeader.split(' ')[1];

      try {
        const session = await client.verifyToken(token);
        
        const response = await handler(req, session);
        return response || NextResponse.next();
      } catch (err: any) {
        return new NextResponse(JSON.stringify({ error: err.message }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        });
      }
    };
  };
}
