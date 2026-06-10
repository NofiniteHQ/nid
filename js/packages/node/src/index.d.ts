import { NidClient } from './core/client';
import { NidConfig } from './types';
export * from './core/client';
export * from './express/middleware';
export * from './types';
export * from './pkce';
export { NidClient };
export declare function createNidClient(config: NidConfig): {
    client: NidClient;
    verifyToken: (token: string) => Promise<import("./types").NidSession>;
    express: {
        requireAuth: (req: import("express").Request, res: import("express").Response, next: import("express").NextFunction) => Promise<void>;
    };
};
//# sourceMappingURL=index.d.ts.map