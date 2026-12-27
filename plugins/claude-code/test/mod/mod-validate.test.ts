// `claude plugin validate --strict` type-checks a plugin's hooks module, which no
// check in this repository does: hooks/ is outside the package's tsconfig, and
// its `claude-code` types come from the host. So the host's own check is run over
// the files the mod ships. It needs the Claude Code CLI and is skipped without
// one, except where AKA_MOD_VALIDATE_TEST is set: CI sets it where it installs
// the CLI, so that a CLI that is missing, fails or is too old fails the run.
import { spawnSync } from 'node:child_process';
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

import { planBareCommand } from '@akasecurity/plugin-sdk/bare-command';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
// @ts-expect-error build/engine.mjs is plain JavaScript
import { buildEngine } from '../../build/engine.mjs';

const PLUGIN_ROOT = fileURLToPath(new URL('../..', import.meta.url));
// The oldest CLI this check has been seen to type-check a hooks module on.
const FIRST_CHECKED = [2, 1, 357] as const;
const TIMEOUT_MS = 60_000;

// eslint-disable-next-line n/no-process-env -- CI's switch from skipping to failing
const REQUIRED = process.env.AKA_MOD_VALIDATE_TEST === '1';

// The CLI reads and writes a throwaway home, never the developer's own.
function claude(home: string, args: string[]): { status: number | null; output: string } {
  const env = {
    // eslint-disable-next-line n/no-process-env -- the CLI is found on the host PATH
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    CLAUDE_CONFIG_DIR: join(home, '.claude'),
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
  };
  const plan = planBareCommand('claude', args, { env });
  const run = spawnSync(plan.file, [...plan.args], {
    ...plan.options,
    env,
    encoding: 'utf8',
    timeout: TIMEOUT_MS,
  });
  // join leaves out what a failed spawn does not set.
  return { status: run.status, output: [run.stdout, run.stderr, run.error?.message].join('') };
}

// Whether the CLI on PATH is new enough, and what it said. Its folder is gone
// when this returns.
function probeCli(): { canTypeCheck: boolean; said: string } {
  const home = mkdtempSync(join(tmpdir(), 'aka-mod-validate-'));
  try {
    const { status, output } = claude(home, ['--version']);
    const said = `claude --version: status ${String(status)}, output ${output}`;
    const found = /^(\d+)\.(\d+)\.(\d+)/.exec(output);
    if (status !== 0 || found === null) return { canTypeCheck: false, said };
    const version = found.slice(1).map(Number);
    const differs = FIRST_CHECKED.findIndex((part, i) => version[i] !== part);
    const canTypeCheck = differs === -1 || (version[differs] ?? 0) > (FIRST_CHECKED[differs] ?? 0);
    return { canTypeCheck, said };
  } finally {
    removeTree(home);
  }
}

describe('claude plugin validate --strict', () => {
  // Probed once the suite runs, so collecting the tests starts no process.
  let cli: ReturnType<typeof probeCli>;
  let scratch: string | undefined;
  let plugin: string;
  let home: string;

  beforeAll(async () => {
    cli = probeCli();
    if (!cli.canTypeCheck && !REQUIRED) return;
    scratch = mkdtempSync(join(tmpdir(), 'aka-mod-validate-'));
    plugin = join(scratch, 'plugin');
    home = join(scratch, 'home');
    mkdirSync(home);
    for (const dir of ['.claude-plugin', 'hooks', 'types']) {
      cpSync(join(PLUGIN_ROOT, dir), join(plugin, dir), { recursive: true });
    }
    // Built here, so a stale or missing hooks/engine.js decides nothing.
    await (buildEngine as (options: { outFile: string }) => Promise<unknown>)({
      outFile: join(plugin, 'hooks', 'engine.js'),
    });
  }, TIMEOUT_MS);

  beforeEach((context) => {
    context.skip(!cli.canTypeCheck && !REQUIRED);
  });

  afterAll(() => {
    if (scratch !== undefined) removeTree(scratch);
  });

  it('runs on a CLI new enough to type-check', () => {
    expect(cli.canTypeCheck, cli.said).toBe(true);
  });

  it(
    'passes on the built mod',
    () => {
      const { status, output } = claude(home, ['plugin', 'validate', '--strict', plugin]);
      expect(status, output).toBe(0);
    },
    TIMEOUT_MS,
  );

  // Without this, a CLI that stopped type-checking would pass the case above.
  it(
    'fails when the engine has no declarations',
    () => {
      const declarations = join(plugin, 'hooks', 'engine.d.ts');
      const kept = join(dirname(plugin), 'engine.d.ts');
      copyFileSync(declarations, kept);
      rmSync(declarations);
      try {
        const { status, output } = claude(home, ['plugin', 'validate', '--strict', plugin]);
        expect(output).toContain('error TS7016');
        expect(status).toBe(1);
      } finally {
        copyFileSync(kept, declarations);
      }
    },
    TIMEOUT_MS,
  );
});
