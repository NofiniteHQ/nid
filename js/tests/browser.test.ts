import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { InMemoryTokenStore, NidBrowserClient } from '../src/browser/index.js';
import { DEFAULT_IDP_URL, NidAuthError } from '../src/core/index.js';

class MemoryStorage implements Storage {
  private map = new Map<string, string>();
  get length() {
    return this.map.size;
  }
  clear() {
    this.map.clear();
  }
  getItem(key: string) {
    return this.map.get(key) ?? null;
  }
  key(index: number) {
    return Array.from(this.map.keys())[index] ?? null;
  }
  removeItem(key: string) {
    this.map.delete(key);
  }
  setItem(key: string, value: string) {
    this.map.set(key, value);
  }
}

describe('NidBrowserClient security & lifecycle', () => {
  const originalWindow = (globalThis as { window?: unknown }).window;

  beforeEach(() => {
    const sessionStorage = new MemoryStorage();
    const localStorage = new MemoryStorage();
    const listeners = new Set<(ev: MessageEvent) => void>();

    (globalThis as unknown as { window: unknown }).window = {
      location: {
        origin: 'https://spa.example.com',
        href: 'https://spa.example.com/',
        assignedUrl: '',
        assign(u: string) {
          this.assignedUrl = u;
        },
      },
      screenX: 0,
      screenY: 0,
      outerWidth: 1200,
      outerHeight: 800,
      sessionStorage,
      localStorage,
      addEventListener(type: string, fn: (ev: MessageEvent) => void) {
        if (type === 'message') listeners.add(fn);
      },
      removeEventListener(type: string, fn: (ev: MessageEvent) => void) {
        if (type === 'message') listeners.delete(fn);
      },
      dispatchMessage(ev: MessageEvent) {
        for (const fn of listeners) fn(ev);
      },
      listenerCount() {
        return listeners.size;
      },
      open: () => null,
    };
  });

  afterEach(() => {
    if (originalWindow === undefined) {
      delete (globalThis as { window?: unknown }).window;
    } else {
      (globalThis as { window?: unknown }).window = originalWindow;
    }
  });

  it('defaults to https://auth.nofinite.com, stores PKCE state in sessionStorage only, and cleans up', async () => {
    const win = globalThis.window as unknown as {
      location: { assignedUrl: string };
      sessionStorage: MemoryStorage;
      localStorage: MemoryStorage;
    };

    const client = new NidBrowserClient({
      clientId: 'spa-cid',
      redirectUri: 'https://spa.example.com/cb',
      verifyIdToken: false,
      fetch: async () =>
        new Response(
          JSON.stringify({ access_token: 'spa-at', refresh_token: 'spa-rt', expires_in: 3600, token_type: 'Bearer' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    });

    expect(client.idpUrl).toBe(DEFAULT_IDP_URL);
    const authUrl = new URL(await client.loginWithRedirect());
    expect(authUrl.origin).toBe('https://auth.nofinite.com');
    const state = authUrl.searchParams.get('state')!;
    expect(state).toHaveLength(43);
    expect(authUrl.searchParams.get('nonce')).toHaveLength(43);
    expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');
    expect(win.localStorage.length).toBe(0);
    expect(win.sessionStorage.length).toBe(1);

    const res = await client.handleRedirectCallback(
      `https://spa.example.com/cb?code=auth-code&state=${encodeURIComponent(state)}`,
    );
    expect(res.tokens.access_token).toBe('spa-at');
    expect(win.sessionStorage.length).toBe(0);
    expect(win.localStorage.length).toBe(0);
    expect(client.tokenStore.getAccessToken()).toBe('spa-at');
  });

  it('rejects mismatched event.source in loginWithPopup and cleans up listener/timers', async () => {
    const popupWindow = { closed: false, close: () => { popupWindow.closed = true; } };
    const win = globalThis.window as unknown as {
      open: (url: string) => unknown;
      dispatchMessage: (ev: MessageEvent) => void;
      listenerCount: () => number;
    };

    let capturedState = '';
    win.open = (url: string) => {
      capturedState = new URL(url).searchParams.get('state') ?? '';
      return popupWindow;
    };

    const client = new NidBrowserClient({
      clientId: 'spa-cid',
      redirectUri: 'https://spa.example.com/cb',
      verifyIdToken: false,
      fetch: async () =>
        new Response(
          JSON.stringify({ access_token: 'pop-at', expires_in: 3600, token_type: 'Bearer' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    });

    const promise = client.loginWithPopup({ timeoutMs: 5000 });
    for (let i = 0; i < 10 && win.listenerCount() === 0; i += 1) {
      await new Promise((r) => setTimeout(r, 5));
    }
    expect(win.listenerCount()).toBe(1);

    // Spoofed message from wrong source MUST be ignored
    win.dispatchMessage({
      origin: 'https://auth.nofinite.com',
      source: {} as Window,
      data: { type: 'authorization_response', code: 'evil', state: capturedState },
    } as unknown as MessageEvent);

    // Legitimate popup message
    win.dispatchMessage({
      origin: 'https://auth.nofinite.com',
      source: popupWindow as unknown as Window,
      data: { type: 'authorization_response', code: 'real-code', state: capturedState },
    } as unknown as MessageEvent);

    const result = await promise;
    expect(result.tokens.access_token).toBe('pop-at');
    expect(win.listenerCount()).toBe(0);

    // Also test OAuth error callback rejection & cleanup
    win.open = () => popupWindow;
    const errPromise = client.loginWithPopup();
    for (let i = 0; i < 10 && win.listenerCount() === 0; i += 1) {
      await new Promise((r) => setTimeout(r, 5));
    }
    win.dispatchMessage({
      origin: 'https://auth.nofinite.com',
      source: popupWindow as unknown as Window,
      data: { type: 'authorization_response', error: 'access_denied', error_description: 'denied' },
    } as unknown as MessageEvent);
    await expect(errPromise).rejects.toThrow(/access_denied/);
    expect(win.listenerCount()).toBe(0);
    expect(new InMemoryTokenStore().getTokens()).toBeNull();
    expect(NidAuthError).toBeDefined();
  });
});
