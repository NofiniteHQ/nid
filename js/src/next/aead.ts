import { base64UrlDecode, base64UrlEncode, utf8Encode } from '../core/crypto.js';
import { NidConfigError, NidError } from '../core/errors.js';

const BANNED_SECRETS = new Set([
  'secret',
  'changeme',
  'change-me',
  'default',
  'default-secret',
  'development',
  'dev-secret',
  'random_state',
  'random_secure_state',
  'nid-dev-secret',
]);

const MAX_SEALED_COOKIE_BYTES = 3800;
const IV_LENGTH_BYTES = 12;

export interface SealedCookieCodec {
  seal(payload: unknown): Promise<string>;
  unseal<T>(sealed: string): Promise<T | null>;
}

function getSubtle(): SubtleCrypto {
  if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.subtle || !globalThis.crypto.getRandomValues) {
    throw new NidConfigError('nid: Web Crypto API is unavailable for cookie encryption');
  }
  return globalThis.crypto.subtle;
}

function validateAndGetKeyMaterial(secret: string | Uint8Array | undefined): Uint8Array<ArrayBuffer> {
  if (!secret) {
    throw new NidConfigError('nid: NID_SESSION_SECRET is required and cannot be empty');
  }

  let raw: Uint8Array;
  if (typeof secret === 'string') {
    const trimmed = secret.trim();
    if (!trimmed) {
      throw new NidConfigError('nid: NID_SESSION_SECRET cannot be whitespace');
    }
    if (BANNED_SECRETS.has(trimmed.toLowerCase())) {
      throw new NidConfigError('nid: NID_SESSION_SECRET cannot use an insecure placeholder value');
    }
    raw = utf8Encode(trimmed);
  } else {
    raw = secret;
  }

  if (raw.byteLength < 32) {
    throw new NidConfigError('nid: NID_SESSION_SECRET must be at least 32 bytes');
  }

  // Reject trivial single-byte repetition (e.g. "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
  const uniqueBytes = new Set(raw);
  if (uniqueBytes.size < 4) {
    throw new NidConfigError('nid: NID_SESSION_SECRET has insufficient entropy');
  }

  const copy = new Uint8Array(new ArrayBuffer(raw.byteLength));
  copy.set(raw);
  return copy;
}

export function createSealedCookieCodec(secret: string | Uint8Array | undefined): SealedCookieCodec {
  const keyMaterial = validateAndGetKeyMaterial(secret);
  let cachedKeyPromise: Promise<CryptoKey> | null = null;

  async function getAesKey(): Promise<CryptoKey> {
    if (!cachedKeyPromise) {
      cachedKeyPromise = (async () => {
        const subtle = getSubtle();
        // Domain-separate cookie key via SHA-256 so >=32 byte secrets of any length yield exact 256-bit key material.
        const digest = await subtle.digest('SHA-256', keyMaterial);
        return subtle.importKey('raw', digest, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
      })();
    }
    return cachedKeyPromise;
  }

  return {
    async seal(payload: unknown): Promise<string> {
      const json = JSON.stringify(payload);
      const plaintextBytes = utf8Encode(json);
      const plaintext = new Uint8Array(new ArrayBuffer(plaintextBytes.byteLength));
      plaintext.set(plaintextBytes);

      const iv = new Uint8Array(new ArrayBuffer(IV_LENGTH_BYTES));
      globalThis.crypto.getRandomValues(iv);

      const key = await getAesKey();
      const encrypted = new Uint8Array(
        await getSubtle().encrypt({ name: 'AES-GCM', iv }, key, plaintext),
      );

      const combined = new Uint8Array(iv.byteLength + encrypted.byteLength);
      combined.set(iv, 0);
      combined.set(encrypted, iv.byteLength);

      const encoded = base64UrlEncode(combined);
      if (encoded.length > MAX_SEALED_COOKIE_BYTES) {
        throw new NidError(
          `nid: sealed cookie exceeds ${MAX_SEALED_COOKIE_BYTES} bytes (${encoded.length}); configure a server-side SessionStore`,
          'cookie_too_large',
        );
      }
      return encoded;
    },

    async unseal<T>(sealed: string): Promise<T | null> {
      if (!sealed || typeof sealed !== 'string') {
        return null;
      }
      try {
        const combined = base64UrlDecode(sealed);
        if (combined.byteLength <= IV_LENGTH_BYTES + 16) {
          return null;
        }
        const iv = new Uint8Array(new ArrayBuffer(IV_LENGTH_BYTES));
        iv.set(combined.subarray(0, IV_LENGTH_BYTES));

        const ciphertextLen = combined.byteLength - IV_LENGTH_BYTES;
        const ciphertext = new Uint8Array(new ArrayBuffer(ciphertextLen));
        ciphertext.set(combined.subarray(IV_LENGTH_BYTES));

        const key = await getAesKey();
        const decrypted = await getSubtle().decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
        const decoded = new TextDecoder().decode(decrypted);
        return JSON.parse(decoded) as T;
      } catch {
        return null;
      }
    },
  };
}
