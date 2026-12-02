import { copyFileSync, mkdtempSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { createSandbox } from '@akasecurity/sandbox';
import { build, type Options } from 'tsup';
import { afterAll, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import config from '../tsup.config.ts';

const WORKER_ENTRY = 'script-worker';

// A plugin ships as scripts with no node_modules beside them, so the worker that runs a policy
// script has to carry its interpreter, and the interpreter's WebAssembly file has to sit next to it.
describe('the policy script worker in the plugin build', () => {
  const dirs: string[] = [];
  afterAll(() => {
    for (const dir of dirs) removeTree(dir);
  });

  it('runs a script from a built worker and its interpreter file, beside nothing else', async () => {
    const { entry, ...shared } = config as Options & { entry: Record<string, string> };
    const source = entry[WORKER_ENTRY];
    if (source === undefined) throw new Error(`tsup.config.ts has no ${WORKER_ENTRY} entry`);

    const dir = mkdtempSync(join(tmpdir(), 'aka-script-worker-'));
    dirs.push(dir);
    await build({
      ...shared,
      config: false,
      entry: { [WORKER_ENTRY]: source },
      outDir: join(dir, 'scripts'),
      onSuccess: () => Promise.resolve(),
      silent: true,
    });
    const wasm = createRequire(
      new URL('../../../packages/sandbox/package.json', import.meta.url),
    ).resolve('@jitl/quickjs-wasmfile-release-sync/wasm');
    copyFileSync(wasm, join(dir, 'scripts', 'quickjs.wasm'));
    expect(readdirSync(join(dir, 'scripts')).sort()).toEqual(['quickjs.wasm', 'script-worker.js']);

    const sandbox = createSandbox({
      workerUrl: pathToFileURL(join(dir, 'scripts', 'script-worker.js')),
      wasmUrl: pathToFileURL(join(dir, 'scripts', 'quickjs.wasm')),
      pool: { startupTimeoutMs: 60_000, queueWaitMs: 60_000 },
      limits: { wallClockMs: 60_000 },
    });
    try {
      expect(
        await sandbox.run({
          source: 'function run(ctx) { return { action: "warn", from: ctx.n }; }',
          entry: 'run',
          args: [{ n: 4 }],
        }),
      ).toMatchObject({ status: 'ok', value: { action: 'warn', from: 4 } });
    } finally {
      await sandbox.close();
    }
  }, 120_000);
});
