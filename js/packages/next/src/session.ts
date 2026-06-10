import { cookies } from 'next/headers';
import { NidSession } from '@nofinite/nid-node';

/**
 * getAuthSession retrieves the session payload from the 'nid_session' cookie.
 * It is meant to be used inside React Server Components.
 */
export async function getAuthSession(): Promise<NidSession | null> {
  const sessionCookie = (await cookies()).get('nid_session');
  if (!sessionCookie || !sessionCookie.value) {
    return null;
  }

  try {
    const session = JSON.parse(sessionCookie.value) as NidSession;
    return session;
  } catch (err) {
    console.error('Failed to parse nofinite session', err);
    return null;
  }
}
