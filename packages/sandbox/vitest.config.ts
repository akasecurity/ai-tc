import { fileURLToPath } from 'node:url';

import { defineConfig } from 'vitest/config';

import { coverageOptions } from '../../test/vitest/coverage.ts';
import { unfinishedModulesReporter } from '../../test/vitest/unfinished-modules-reporter.ts';

const noNetworkGuard = fileURLToPath(new URL('../../test/setup/no-network.ts', import.meta.url));
const noWasmCodeGc = fileURLToPath(new URL('../../test/setup/no-wasm-code-gc.ts', import.meta.url));

export default defineConfig({
  plugins: [unfinishedModulesReporter()],
  test: {
    setupFiles: [noNetworkGuard, noWasmCodeGc],
    coverage: coverageOptions(import.meta.url),
    environment: 'node',
    testTimeout: 20_000,
    hookTimeout: 20_000,
  },
});
