import { NextRequest, NextResponse } from 'next/server';
import { NidClient, NidSession } from '@nofinite/nid-node';
export declare function createAuthMiddleware(client: NidClient): (handler: (req: NextRequest, session: NidSession) => Promise<NextResponse | void> | NextResponse | void) => (req: NextRequest) => Promise<NextResponse<unknown>>;
//# sourceMappingURL=middleware.d.ts.map