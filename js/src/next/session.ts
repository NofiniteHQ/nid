import { createSealedCookieCodec } from './aead.js';
import type { GetAuthSessionOptions, NextCookieStoreLike, NidAppSession } from './types.js';

const DEFAULT_SESSION_COOKIE = 'nid_session';

interface StoredSessionRef {
  sid: string;
  expiresAt: number;
}

async function resolveNextCookieStore(): Promise<NextCookieStoreLike> {
  const nextHeadersModule = 'next/headers';
  const mod = (await import(/* @vite-ignore */ nextHeadersModule)) as {
    cookies: () => Promise<NextCookieStoreLike>;
  };
  return mod.cookies();
}

export async function getAuthSession(
  options: GetAuthSessionOptions = {},
): Promise<NidAppSession | null> {
  const sessionSecret =
    options.sessionSecret ??
    (typeof process !== 'undefined' ? process.env?.NID_SESSION_SECRET : undefined);

  const codec = createSealedCookieCodec(sessionSecret);
  const cookieName = options.cookieName ?? DEFAULT_SESSION_COOKIE;

  let rawCookie = options.cookieValue;
  if (rawCookie === undefined) {
    const store = options.cookies ?? (await resolveNextCookieStore());
    rawCookie = store.get(cookieName)?.value;
  }

  if (!rawCookie) {
    return null;
  }

  const unsealed = await codec.unseal<NidAppSession | StoredSessionRef>(rawCookie);
  if (!unsealed || typeof unsealed.expiresAt !== 'number' || unsealed.expiresAt <= Date.now()) {
    return null;
  }

  if ('sid' in unsealed && typeof unsealed.sid === 'string') {
    if (!options.sessionStore) {
      return null;
    }
    const stored = await options.sessionStore.get(unsealed.sid);
    if (!stored || stored.expiresAt <= Date.now()) {
      return null;
    }
    return stored;
  }

  const session = unsealed as NidAppSession;
  if (!session.sub || !session.accessToken) {
    return null;
  }
  return session;
}
