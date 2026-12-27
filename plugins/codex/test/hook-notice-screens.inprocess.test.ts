// The screens that say whether Codex is running the hooks, run in-process so
// coverage sees the source the built scripts are bundled from. Each script does
// its work at module load, so the module registry is reset before every import,
// `process.exit` throws to stop it where the script would, and `os.homedir()`
// points at a throwaway home per case.
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import type * as NodeOs from 'node:os';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { markScreenCommand } from '../src/hook-trust.ts';

const osHome = vi.hoisted(() => ({ dir: '' }));
vi.mock('node:os', async (importActual) => {
  const actual = await importActual<typeof NodeOs>();
  return {
    ...actual,
    homedir: () => {
      if (osHome.dir === '') throw new Error('no home directory');
      return osHome.dir;
    },
  };
});

const SESSION_ID = '01a2a170-6005-7e93-a907-a0c02592c4ea';
const MISSING = "Codex left no mark of aka-codex's PreToolUse hook for this command";
const UNCHECKED = "Could not check whether Codex runs aka-codex's PreToolUse hook in this session";

class Exit extends Error {
  constructor(readonly code: number) {
    super(`exit ${String(code)}`);
  }
}

beforeEach(() => {
  osHome.dir = mkdtempSync(join(tmpdir(), 'aka-codex-notice-'));
});

afterEach(() => {
  vi.restoreAllMocks();
  removeTree(osHome.dir);
  osHome.dir = '';
});

const SCRIPTS = {
  query: () => import('../src/query.ts'),
  intro: () => import('../src/intro.ts'),
  firstrun: () => import('../src/firstrun.ts'),
} as const;

async function run(script: keyof typeof SCRIPTS, args: readonly string[]): Promise<string> {
  vi.resetModules();
  const argv = process.argv;
  process.argv = [process.execPath, `${script}.js`, ...args, '--session', SESSION_ID];
  let stdout = '';
  let code: number | undefined;
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
    stdout += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
    return true;
  });
  vi.spyOn(process, 'exit').mockImplementation(((status?: number) => {
    throw new Exit(status ?? 0);
  }) as typeof process.exit);
  try {
    await SCRIPTS[script]();
  } catch (err) {
    if (!(err instanceof Exit)) throw err;
    code = err.code;
  } finally {
    process.argv = argv;
    vi.restoreAllMocks();
  }
  expect(code).toBe(0);
  return stdout;
}

function mark(...steps: ('seen' | 'scanned')[]): void {
  const dataDir = join(osHome.dir, '.aka', 'data');
  mkdirSync(dataDir, { recursive: true });
  for (const step of steps) markScreenCommand(dataDir, SESSION_ID, step);
}

const SCREENS = [
  { name: 'health', script: 'query', args: ['health'], body: 'Setup health' },
  { name: 'findings', script: 'query', args: ['findings'], body: 'No findings recorded yet' },
  { name: 'recommend', script: 'query', args: ['recommend'], body: 'No recommendations yet' },
  { name: 'setup intro', script: 'intro', args: ['no-manifest.json'], body: 'AKA Security' },
  { name: 'setup summary', script: 'firstrun', args: [], body: 'Try:' },
] as const;

describe.each(SCREENS)('$name', ({ script, args, body }) => {
  it('names /hooks when the hook left no mark', async () => {
    const out = await run(script, args);
    expect(out).toContain(body);
    expect(out).toContain(MISSING);
    expect(out).toContain('/hooks');
  });

  it('is quiet once for a scanned command, then could not check', async () => {
    mark('seen', 'scanned');
    const first = await run(script, args);
    expect(first).toContain(body);
    expect(first).not.toContain(MISSING);
    expect(first).not.toContain(UNCHECKED);
    expect(await run(script, args)).toContain(UNCHECKED);
  });
});

it('health gives no score when the hook saw the command and did not scan it', async () => {
  mark('seen');
  const out = await run('query', ['health']);
  expect(out).toContain(UNCHECKED);
  expect(out).not.toMatch(/\/ ?100/);
  expect(out).not.toContain('Scan coverage');
});

it.each([
  { script: 'query', args: ['health'], body: 'AKA could not read your data yet' },
  { script: 'firstrun', args: [], body: "I couldn't check my records just now" },
] as const)('$script keeps the notice when the store cannot be created', async (screen) => {
  writeFileSync(join(osHome.dir, '.aka'), 'a file where the data folder belongs');
  const out = await run(screen.script, screen.args);
  expect(out).toContain(screen.body);
  expect(out).toContain(MISSING);
});

it('a screen without a health score leaves the notice out when the store is unreadable', async () => {
  writeFileSync(join(osHome.dir, '.aka'), 'a file where the data folder belongs');
  const out = await run('query', ['tokens']);
  expect(out).toContain('AKA could not read your data yet');
  expect(out).not.toContain('aka-codex');
});

it('a screen with a score says it could not check when the config cannot be loaded', async () => {
  const home = osHome.dir;
  osHome.dir = '';
  try {
    const out = await run('query', ['health']);
    expect(out).toContain('AKA could not read your data yet');
    expect(out).toContain(UNCHECKED);
  } finally {
    osHome.dir = home;
  }
});
