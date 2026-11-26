import { PKCEPair } from './types.js';

function getWebCrypto(): Crypto {
  if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.getRandomValues || !globalThis.crypto.subtle) {
    throw new Error('nid: Web Crypto API is unavailable in this runtime');
  }
  return globalThis.crypto;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlDecode(input: string): Uint8Array {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function utf8Encode(value: string): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(value);
  const copy = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  copy.set(encoded);
  return copy;
}

export function randomBase64Url(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  getWebCrypto().getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

export function generateState(): string {
  return randomBase64Url(32);
}

export function generateNonce(): string {
  return randomBase64Url(32);
}

export async function generatePKCE(): Promise<PKCEPair> {
  const codeVerifier = randomBase64Url(32);
  const digest = await getWebCrypto().subtle.digest('SHA-256', utf8Encode(codeVerifier));
  const codeChallenge = base64UrlEncode(new Uint8Array(digest));
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: 'S256',
  };
}

export async function computeAtHash(accessToken: string): Promise<string> {
  const digest = await getWebCrypto().subtle.digest('SHA-256', utf8Encode(accessToken));
  const leftHalf = new Uint8Array(digest, 0, 16);
  return base64UrlEncode(leftHalf);
}

export function constantTimeEqual(a: string, b: string): boolean {
  const aBytes = utf8Encode(a);
  const bBytes = utf8Encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}
