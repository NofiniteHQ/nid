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
export function createRequireAuth(client: NidClient) {
  return async (req: Request, res: Response, next: NextFunction) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.toLowerCase().startsWith('bearer ')) {
      res.status(401).json({ error: 'nid: missing or invalid authorization header' });
      return;
    }

    const token = authHeader.split(' ')[1];
    if (!token) {
      res.status(401).json({ error: 'Missing or invalid token format' });
      return;
    }

    try {
      const session = await client.verifyToken(token);
      req.nidSession = session;
      next();
    } catch (err: any) {
      res.status(401).json({ error: err.message });
    }
  };
}
