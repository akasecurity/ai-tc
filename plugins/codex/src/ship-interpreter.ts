import { copyFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';

/**
 * Copies the interpreter's WebAssembly file into `outDir`, beside the scripts, where the policy
 * script worker reads it from. Used by the build.
 */
export function shipInterpreterFile(outDir: string): void {
  const sandbox = createRequire(new URL('../../../packages/sandbox/package.json', import.meta.url));
  copyFileSync(
    sandbox.resolve('@jitl/quickjs-wasmfile-release-sync/wasm'),
    join(outDir, 'quickjs.wasm'),
  );
}
