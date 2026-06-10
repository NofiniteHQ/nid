import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NidClient } from '../src/core/client';

describe('NidClient', () => {
  const config = {
    clientId: 'test-client-id',
    clientSecret: 'test-secret',
    idpUrl: 'https://test-idp.nofinite.com'
  };

  let client: NidClient;

  beforeEach(() => {
    client = new NidClient(config);
    global.fetch = vi.fn();
  });

  it('should initialize with a client ID', () => {
    expect(client).toBeDefined();
  });

  describe('constructor', () => {
    it('throws if clientId is missing', () => {
      expect(() => new NidClient({} as any)).toThrow('nid: clientId is required');
    });
  });

  it('should generate correct auth URL', () => {
    const url = client.getAuthUrl({ state: 'xyz', codeChallenge: 'abc' });
    expect(url).toContain('client_id=test-client-id');
    expect(url).toContain('state=xyz');
    expect(url).toContain('code_challenge=abc');
  });

  it('should exchange code successfully', async () => {
    const mockResponse = {
      ok: true,
      json: async () => ({ access_token: 'access123', id_token: 'id123', expires_in: 3600, token_type: 'Bearer' })
    };
    (global.fetch as any).mockResolvedValueOnce(mockResponse);

    const tokens = await client.exchangeCode('code123', 'verifier123');
    expect(tokens.access_token).toBe('access123');
    
    // Check if fetch was called with correct arguments
    expect(global.fetch).toHaveBeenCalledWith('https://test-idp.nofinite.com/token', expect.objectContaining({
      method: 'POST',
      body: expect.stringContaining('grant_type=authorization_code')
    }));
  });

  it('throws on non-ok response', async () => {
    global.fetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 400
    });

    await expect(client.exchangeCode('code123')).rejects.toThrow('nid: token exchange failed with status 400');
  });
});
