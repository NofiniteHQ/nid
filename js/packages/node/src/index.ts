import { NidClient } from './core/client';
import { createRequireAuth } from './express/middleware';
import { NidConfig } from './types';

export * from './core/client';
export * from './express/middleware';
export * from './types';
export * from './pkce';
export { NidClient };

export function createNidClient(config: NidConfig) {
  const client = new NidClient(config);
  return {
    client,
    verifyToken: client.verifyToken.bind(client),
    express: {
      requireAuth: createRequireAuth(client),
    },
  };
}
