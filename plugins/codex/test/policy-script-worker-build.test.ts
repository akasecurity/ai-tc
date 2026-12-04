import { execFile } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

import { build, type Options } from 'tsup';
import { afterAll, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { shipInterpreterFile } from '../src/ship-interpreter.ts';
import config from '../tsup.config.ts';

const WORKER_ENTRY = 'script-worker';
const PROBE = join(import.meta.dirname, 'helpers', 'policy-script-probe.ts');

interface ProbeOutput {
  run: { ok: boolean; reason?: string; value?: unknown };
  elapsedMs: number;
}

// A plugin ships as scripts with no node_modules beside them. The sandbox the hooks build with no
// options has to find its worker and the interpreter's WebAssembly file next to the script that is
// running, so the probe is built into a scripts directory beside the worker and run from there.
describe('the policy script sandbox in a hook output directory', () => {
  const dirs: string[] = [];
  afterAll(() => {
    for (const dir of dirs) removeTree(dir);
  });

  async function built(options: { shipInterpreter: boolean }): Promise<string> {
    const { entry, ...shared } = config as Options & { entry: Record<string, string> };
    const worker = entry[WORKER_ENTRY];
    if (worker === undefined) throw new Error(`tsup.config.ts has no ${WORKER_ENTRY} entry`);
    const dir = mkdtempSync(join(tmpdir(), 'aka-script-hook-'));
    dirs.push(dir);
    const outDir = join(dir, 'scripts');
    await build({
      ...shared,
      config: false,
      entry: { [WORKER_ENTRY]: worker, 'policy-script-probe': PROBE },
      outDir,
      onSuccess: () => {
        if (options.shipInterpreter) shipInterpreterFile(outDir);
        return Promise.resolve();
      },
      silent: true,
    });
    return outDir;
  }

  const probe = async (outDir: string, limits: object): Promise<ProbeOutput> => {
    const { stdout } = await promisify(execFile)(
      process.execPath,
      [join(outDir, 'policy-script-probe.js'), JSON.stringify(limits)],
      { cwd: join(outDir, '..', '..') },
    );
    return JSON.parse(stdout) as ProbeOutput;
  };

  it('runs a script with no options, from a bundle that has only what the build ships', async () => {
    const outDir = await built({ shipInterpreter: true });
    const { run } = await probe(outDir, { wallClockMs: 30_000 });
    expect(run).toMatchObject({ ok: true, value: { action: 'warn', n: 4 } });
  }, 120_000);

  it('reports the sandbox unavailable, and quickly, when the interpreter file was not shipped', async () => {
    const outDir = await built({ shipInterpreter: false });
    const { run, elapsedMs } = await probe(outDir, { wallClockMs: 30_000 });
    expect(run).toMatchObject({ ok: false, reason: 'sandbox_unavailable' });
    expect(elapsedMs).toBeLessThan(4_000);
  }, 120_000);
});
