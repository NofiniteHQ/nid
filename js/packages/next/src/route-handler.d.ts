import { NextRequest, NextResponse } from 'next/server';
import { NidClient } from '@nofinite/nid-node';
export declare function handleAuth(client: NidClient, options?: {
    baseUrl?: string;
}): (req: NextRequest, { params }: {
    params: {
        nofinite?: string | string[];
    };
}) => Promise<NextResponse<unknown>>;
//# sourceMappingURL=route-handler.d.ts.map