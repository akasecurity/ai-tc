import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';

import type { HandoffGitState } from '@akasecurity/schema';

import type { BareCommandDeps } from '../bare-command.ts';
import { planBareCommand } from '../bare-command.ts';

// How long one git command may take before its answer is given up on.
const GIT_TIMEOUT_MS = 10_000;

// The standard output of `git -C <dir> <args>`, or `undefined` when git could
// not be run, failed, or timed out. The directory rides `-C`, so the spawn
// itself never depends on the caller's working directory. git is only ever
// spawned as an executable: a plan that needs a shell runs nothing.
function git(dir: string, args: readonly string[], deps: BareCommandDeps): string | undefined {
  try {
    const plan = planBareCommand('git', ['-C', dir, ...args], deps);
    if (plan.viaShell) return undefined;
    const result = spawnSync(plan.file, [...plan.args], {
      encoding: 'utf8',
      timeout: GIT_TIMEOUT_MS,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'ignore'],
      shell: false,
      cwd: plan.options.cwd,
    });
    return result.status === 0 && typeof result.stdout === 'string' ? result.stdout : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The path `git rev-parse --show-toplevel` printed, with the platform's own
 * separators; git prints forward slashes on every platform. `undefined` when
 * git printed nothing.
 */
export function gitRootFromOutput(
  output: string | undefined,
  toNative: (path: string) => string = resolve,
): string | undefined {
  const root = output?.trim();
  return root === undefined || root === '' ? undefined : toNative(root);
}

/**
 * The root of the git checkout `dir` is in, with the platform's own path
 * separators, or `undefined` when it is in none.
 */
export function gitTopLevel(dir: string, deps: BareCommandDeps = {}): string | undefined {
  return gitRootFromOutput(git(dir, ['rev-parse', '--show-toplevel'], deps));
}

/**
 * `git status --short` and `git diff --stat` for the checkout `dir` is in, or
 * `undefined` when either could not be read.
 */
export function readHandoffGitState(
  dir: string,
  deps: BareCommandDeps = {},
): HandoffGitState | undefined {
  const status = git(dir, ['status', '--short'], deps);
  const diffStat = git(dir, ['diff', '--stat'], deps);
  if (status === undefined || diffStat === undefined) return undefined;
  return { status, diffStat };
}
