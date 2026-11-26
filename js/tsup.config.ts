import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    index: 'src/core/index.ts',
    browser: 'src/browser/index.ts',
    node: 'src/node/index.ts',
    express: 'src/express/index.ts',
    next: 'src/next/index.ts',
  },
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  sourcemap: false,
  splitting: false,
  treeshake: true,
  target: 'es2022',
  external: ['express', 'next', 'next/headers', 'next/server'],
});
