// Every module the mod loads has to reach the user. The host refuses the whole mod
// when one import is missing, so the files are derived from the import graph of
// what hooks.json names and looked for in the two lists that decide what ships:
// the published package's file list, and the outputs Turbo restores on a cache hit
// (a build output missing there is absent from a release built from the cache).
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { build } from 'esbuild';
import { describe, expect, it } from 'vitest';

const PLUGIN_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

const readJson = (rel: string): unknown => JSON.parse(readFileSync(join(PLUGIN_ROOT, rel), 'utf8'));

/** Every file the mod loads, as posix paths from the plugin root. */
async function modFiles(): Promise<string[]> {
  const { modules } = readJson('hooks/hooks.json') as { modules: string[] };
  const { metafile } = await build({
    absWorkingDir: PLUGIN_ROOT,
    entryPoints: modules.map((module) => join('hooks', module)),
    bundle: true,
    write: false,
    outdir: 'unused',
    format: 'esm',
    platform: 'neutral',
    external: ['claude-code'],
    metafile: true,
    logLevel: 'silent',
  });
  return Object.keys(metafile.inputs).sort();
}

/** The files `pnpm publish` would send, with the package's own scripts not run. */
function packedFiles(): string[] {
  const stdout = execFileSync(
    'pnpm',
    ['--config.ignore-scripts=true', 'pack', '--dry-run', '--json'],
    // Windows resolves `pnpm` to a .cmd shim, which only a shell can start. The
    // arguments are constants.
    { cwd: PLUGIN_ROOT, encoding: 'utf8', shell: process.platform === 'win32' },
  );
  const { files } = JSON.parse(stdout.slice(stdout.indexOf('{'))) as { files: { path: string }[] };
  return files.map(({ path }) => path.replaceAll('\\', '/'));
}

describe('the files the mod loads', () => {
  it('are the mod, its engine and the engine’s rule data', async () => {
    expect(await modFiles()).toEqual(['hooks/engine-rules.js', 'hooks/engine.js', 'hooks/mod.ts']);
  });

  it('are all in the published package', async () => {
    const packed = new Set(packedFiles());
    expect((await modFiles()).filter((file) => !packed.has(file))).toEqual([]);
  });

  // Not loaded at run time: `claude plugin validate` reads it to type-check the mod.
  it('come with the engine’s declarations in the published package', () => {
    expect(packedFiles()).toContain('hooks/engine.d.ts');
  });

  it('are restored by Turbo when the build writes them', async () => {
    const { tasks } = readJson('turbo.json') as { tasks: { build: { outputs: string[] } } };
    const built = (await modFiles()).filter((file) => file.endsWith('.js'));
    expect(built.filter((file) => !tasks.build.outputs.includes(file))).toEqual([]);
  });
});
