// The screens that say whether Antigravity runs the hook, and the hook that leaves
// what they look for, run in-process so coverage sees the source the built scripts
// are bundled from. Each script does
// its work at module load, so the module registry is reset before every import,
// `process.exit` throws to stop it where the script would, and `os.homedir()`
// points at a throwaway home per case.
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import type * as NodeOs from 'node:os';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { screenMarker } from '../src/hook-notice.ts';
import type * as Shared from '../src/hooks/shared.ts';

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
const MISSING = "aka-antigravity's PreToolUse hook left no mark for this command";
const UNCHECKED =
  "Could not check whether Antigravity runs aka-antigravity's PreToolUse hook in this session";

// The one input a test cannot hand a hook. Everything else of the module stays real.
const stdin = vi.hoisted(() => ({ payload: '' }));
vi.mock('../src/hooks/shared.ts', async (importActual) => ({
  ...(await importActual<typeof Shared>()),
  readStdin: () => Promise.resolve(stdin.payload),
}));

class Exit extends Error {
  constructor(readonly code: number) {
    super(`exit ${String(code)}`);
  }
}

beforeEach(() => {
  osHome.dir = mkdtempSync(join(tmpdir(), 'aka-agy-notice-'));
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
  'pre-tool-use': () => import('../src/hooks/pre-tool-use.ts'),
} as const;

async function run(script: keyof typeof SCRIPTS, args: readonly string[]): Promise<string> {
  vi.resetModules();
  const argv = process.argv;
  process.argv = [process.execPath, `${script}.js`, ...args, '--session', SESSION_ID];
  let stdout = '';
  let code: number | undefined;
  vi.spyOn(process.stdout, 'write').mockImplementation(((
    chunk: string | Uint8Array,
    written?: () => void,
  ) => {
    stdout += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
    written?.();
    return true;
  }) as typeof process.stdout.write);
  // The hook says there that it could not open its store.
  vi.spyOn(process.stderr, 'write').mockReturnValue(true);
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

const HEALTH =
  'node "/p/aka-antigravity/scripts/query.js" health --session "$ANTIGRAVITY_CONVERSATION_ID"';

function mark(...steps: ('seen' | 'scanned')[]): void {
  const dataDir = join(osHome.dir, '.aka', 'data');
  mkdirSync(dataDir, { recursive: true });
  const call = { name: 'run_command', args: { CommandLine: HEALTH } };
  const answered = screenMarker(dataDir, SESSION_ID, call);
  if (steps.includes('scanned')) answered({ decision: 'allow' });
}

/** Runs the hook on a command, and returns what it answers. */
async function hook(command: string): Promise<unknown> {
  stdin.payload = JSON.stringify({
    toolCall: { name: 'run_command', args: { CommandLine: command } },
    conversationId: SESSION_ID,
    stepIdx: 0,
    workspacePaths: [osHome.dir],
  });
  return JSON.parse(await run('pre-tool-use', []));
}

const SCREENS = [
  { name: 'health', script: 'query', args: ['health'], body: 'Setup health' },
  { name: 'findings', script: 'query', args: ['findings'], body: 'No findings recorded yet' },
  { name: 'recommend', script: 'query', args: ['recommend'], body: 'No recommendations yet' },
  { name: 'setup intro', script: 'intro', args: ['no-manifest.json'], body: 'AKA Security' },
  { name: 'setup summary', script: 'firstrun', args: [], body: 'Try:' },
] as const;

describe.each(SCREENS)('$name', ({ script, args, body }) => {
  it('says where to look when the hook left no mark', async () => {
    const out = await run(script, args);
    expect(out).toContain(body);
    expect(out).toContain(MISSING);
    expect(out).toContain('~/.gemini/antigravity-cli/log/');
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

it('health says it could not check when the config cannot be loaded', async () => {
  const home = osHome.dir;
  osHome.dir = '';
  try {
    const out = await run('query', ['health']);
    expect(out).toContain('AKA could not read your data yet');
    expect(out).toContain(UNCHECKED);
    const other = await run('query', ['tokens']);
    expect(other).not.toContain('aka-antigravity');
  } finally {
    osHome.dir = home;
  }
});

it('a screen without a health score leaves the notice out when the store is unreadable', async () => {
  writeFileSync(join(osHome.dir, '.aka'), 'a file where the data folder belongs');
  const out = await run('query', ['tokens']);
  expect(out).toContain('AKA could not read your data yet');
  expect(out).not.toContain('aka-antigravity');
});

describe('health after the hook itself', () => {
  it('gives a score when the hook let the command run', async () => {
    expect(await hook(HEALTH)).toEqual({ decision: 'allow' });
    const out = await run('query', ['health']);
    expect(out).toMatch(/health \d+\/100/);
    expect(out).toContain('Scan coverage');
  });

  it('gives none when the hook saw only another command', async () => {
    expect(await hook('ls -la')).toEqual({ decision: 'allow' });
    const out = await run('query', ['health']);
    expect(out).toContain(MISSING);
    expect(out).not.toMatch(/\/ ?100/);
  });

  it('could not check when the hook has no store to scan with', async () => {
    mkdirSync(join(osHome.dir, '.aka', 'data', 'aka.db'), { recursive: true });
    expect(await hook(HEALTH)).toEqual({ decision: 'allow' });
    expect(await run('query', ['health'])).toContain(UNCHECKED);
  });
});
