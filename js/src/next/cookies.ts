import type { NextAuthRequest } from './types.js';

export interface SerializeCookieOptions {
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: 'Lax' | 'Strict' | 'None';
  maxAge?: number;
  path?: string;
}

export function parseCookieHeader(header: string | null | undefined): Map<string, string> {
  const result = new Map<string, string>();
  if (!header) {
    return result;
  }

  const pairs = header.split(';');
  for (const pair of pairs) {
    const eqIndex = pair.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }
    const name = pair.slice(0, eqIndex).trim();
    const rawValue = pair.slice(eqIndex + 1).trim();
    if (!name) {
      continue;
    }
    try {
      result.set(name, decodeURIComponent(rawValue));
    } catch {
      result.set(name, rawValue);
    }
  }
  return result;
}

export function getRequestCookie(req: NextAuthRequest, name: string): string | undefined {
  const fromCookiesApi = req.cookies?.get(name)?.value;
  if (fromCookiesApi !== undefined) {
    return fromCookiesApi;
  }
  return parseCookieHeader(req.headers.get('cookie')).get(name);
}

export function serializeSetCookie(
  name: string,
  value: string,
  options: SerializeCookieOptions = {},
): string {
  const parts = [`${name}=${encodeURIComponent(value)}`];
  parts.push(`Path=${options.path ?? '/'}`);
  if (typeof options.maxAge === 'number') {
    parts.push(`Max-Age=${Math.max(0, Math.floor(options.maxAge))}`);
  }
  if (options.httpOnly ?? true) {
    parts.push('HttpOnly');
  }
  if (options.secure) {
    parts.push('Secure');
  }
  parts.push(`SameSite=${options.sameSite ?? 'Lax'}`);
  return parts.join('; ');
}

export function shouldUseSecureCookie(baseUrl: string, override?: boolean): boolean {
  if (typeof override === 'boolean') {
    return override;
  }
  try {
    const parsed = new URL(baseUrl);
    return parsed.protocol === 'https:';
  } catch {
    return true;
  }
}

export function sanitizeReturnTo(raw: string | null | undefined, fallback = '/'): string {
  const safeFallback = fallback.startsWith('/') && !fallback.startsWith('//') ? fallback : '/';
  if (!raw) {
    return safeFallback;
  }
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
    return safeFallback;
  }
  if (trimmed.includes('\\') || trimmed.includes('://')) {
    return safeFallback;
  }
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return safeFallback;
    }
  }
  return trimmed;
}
