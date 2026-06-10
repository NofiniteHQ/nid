import { describe, it, expect } from 'vitest';
import { createAuthMiddleware } from '../src/middleware';

describe('Next.js Middleware', () => {
  it('should create auth middleware successfully', () => {
    // Basic test to verify exports and structure
    const middleware = createAuthMiddleware({} as any);
    expect(middleware).toBeDefined();
  });
});
