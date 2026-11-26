import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { NidSession } from '../core/types.js';
import type { NidClient } from '../node/index.js';

export interface NidAuthenticatedRequest extends Request {
  nidSession?: NidSession;
}

export interface ExpressAuthOptions {
  onError?: (err: unknown, req: Request, res: Response) => void;
}

function sendJsonError(res: Response, status: number, error: string, message: string): void {
  if (status === 401) {
    res.setHeader('WWW-Authenticate', `Bearer error="${error}"`);
  }
  res.status(status).json({ error, message });
}

export function createRequireAuth(client: NidClient, options?: ExpressAuthOptions): RequestHandler {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      sendJsonError(res, 401, 'missing_authorization', 'Unauthorized');
      return;
    }

    const token = authHeader.slice(7).trim();
    if (!token) {
      sendJsonError(res, 401, 'invalid_authorization_format', 'Unauthorized');
      return;
    }

    try {
      const session = await client.verifyAccessToken(token);
      (req as NidAuthenticatedRequest).nidSession = session;
      next();
    } catch (err) {
      if (options?.onError) {
        options.onError(err, req, res);
        return;
      }
      sendJsonError(res, 401, 'invalid_token', 'Unauthorized');
    }
  };
}

export function requireScopes(...scopes: string[]): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const session = (req as NidAuthenticatedRequest).nidSession;
    if (!session) {
      sendJsonError(res, 401, 'unauthenticated', 'Unauthorized');
      return;
    }

    const missing = scopes.some((scope) => !session.scp.includes(scope));
    if (missing) {
      sendJsonError(res, 403, 'insufficient_scope', 'Forbidden');
      return;
    }
    next();
  };
}

export function requireTenant(extractor: (req: Request) => string | undefined): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const session = (req as NidAuthenticatedRequest).nidSession;
    if (!session) {
      sendJsonError(res, 401, 'unauthenticated', 'Unauthorized');
      return;
    }

    const expectedTenant = extractor(req);
    if (!expectedTenant || !session.tid || session.tid !== expectedTenant) {
      sendJsonError(res, 403, 'tenant_mismatch', 'Forbidden');
      return;
    }
    next();
  };
}

/**
 * Ensures the authenticated session used at least one of the listed AMR methods (e.g. 'mfa', 'hwk').
 */
export function requireAmr(...methods: string[]): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const session = (req as NidAuthenticatedRequest).nidSession;
    if (!session) {
      sendJsonError(res, 401, 'unauthenticated', 'Unauthorized');
      return;
    }

    const satisfied =
      methods.length === 0
        ? session.amr.length > 0
        : methods.some((method) => session.amr.includes(method));
    if (!satisfied) {
      sendJsonError(res, 403, 'insufficient_authentication_strength', 'Forbidden');
      return;
    }
    next();
  };
}
