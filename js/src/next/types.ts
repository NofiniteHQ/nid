export interface NidAppSession {
  sub: string;
  tid?: string;
  reg?: string;
  amr?: string[];
  scp?: string[];
  email?: string;
  emailVerified?: boolean;
  name?: string;
  expiresAt: number;
  accessToken: string;
  refreshToken?: string;
}

export interface SessionStore {
  get(sessionId: string): Promise<NidAppSession | null>;
  set(sessionId: string, session: NidAppSession, ttlSeconds: number): Promise<void>;
  delete(sessionId: string): Promise<void>;
}

export interface CookieStoreEntry {
  name: string;
  value: string;
}

export interface NextCookieAttributes {
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: 'lax' | 'strict' | 'none' | 'Lax' | 'Strict' | 'None';
  maxAge?: number;
  path?: string;
}

export interface NextCookieStoreLike {
  get(name: string): CookieStoreEntry | undefined;
  set?(name: string, value: string, options?: NextCookieAttributes): void;
  delete?(name: string): void;
}

export interface NextAuthRequest extends Request {
  nextUrl?: URL;
  cookies?: {
    get(name: string): CookieStoreEntry | undefined;
  };
}

export interface HandleAuthOptions {
  baseUrl?: string;
  sessionSecret?: string;
  sessionCookieName?: string;
  txCookieName?: string;
  sessionStore?: SessionStore;
  cookieSecure?: boolean;
  defaultReturnTo?: string;
  onSessionCreated?: (session: NidAppSession) => Promise<void> | void;
}

export interface GetAuthSessionOptions {
  sessionSecret?: string;
  cookieName?: string;
  cookieValue?: string;
  cookies?: NextCookieStoreLike;
  sessionStore?: SessionStore;
}

export interface CreateAuthMiddlewareOptions {
  idpUrl?: string;
  clientId?: string;
  tenantId?: string;
  sessionSecret: string;
  sessionCookieName?: string;
  sessionStore?: SessionStore;
  loginPath?: string;
  apiPrefix?: string;
  publicPaths?: string[];
  fetch?: typeof fetch;
}
