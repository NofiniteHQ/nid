import { Request, Response, NextFunction } from 'express';
import { NidClient } from '../core/client';
import { NidSession } from '../types';
declare global {
    namespace Express {
        interface Request {
            nidSession?: NidSession;
        }
    }
}
/**
 * Creates an Express middleware that requires a valid Nofinite Bearer token.
 *
 * @param client The configured NidClient instance.
 * @returns An Express middleware function.
 */
export declare function createRequireAuth(client: NidClient): (req: Request, res: Response, next: NextFunction) => Promise<void>;
//# sourceMappingURL=middleware.d.ts.map