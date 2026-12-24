import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { codexHookTrust } from '../src/codex-hook-trust.ts';
import {
  assertShimResolves,
  SHIM_NEEDS_SHELL,
  WINDOWS_SYSTEM_DIRS,
  WINDOWS_SYSTEM_ENV,
  writeCommandShim,
} from './helpers/path-shim.ts';

// A stand-in `codex app-server` that speaks the same line protocol. It answers
// `hooks/list` from `answer.json`, and only after `initialize` and
// `initialized`, which is the order the real server insists on.
const SERVER = `
const { readFileSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');
const mode = readFileSync(join(__dirname, 'mode'), 'utf8');
if (mode === 'exit') process.exit(3);
if (mode === 'holder') {
  // Has this server's output open and outlives it.
  const { pid } = require('node:child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 8_000)'], { stdio: 'inherit' });
  writeFileSync(join(__dirname, 'holder'), String(pid));
}
if (mode === 'stubborn') process.on('SIGTERM', () => {});
const seen = [];
require('node:readline').createInterface({ input: process.stdin }).on('line', (line) => {
  const m = JSON.parse(line);
  seen.push(m.method);
  writeFileSync(join(__dirname, 'seen.json'), JSON.stringify({ argv: process.argv.slice(2), cwd: process.cwd(), pid: process.pid, seen }));
  if (mode === 'silent' || mode === 'stubborn' || mode === 'holder') return;
  if (mode === 'garbage') { process.stdout.write('not json\\n'); return; }
  if (m.method === 'initialize') process.stdout.write(JSON.stringify({ id: m.id, result: {} }) + '\\n');
  if (m.method === 'hooks/list') {
    process.stdout.write(JSON.stringify({ method: 'some/notification', params: {} }) + '\\n');
    const text = readFileSync(join(__dirname, 'answer.json'), 'utf8').replace('"ID"', String(m.id)) + '\\n';
    // Two writes, so one answer arrives split across chunks.
    process.stdout.write(text.slice(0, 40), () => setTimeout(() => process.stdout.write(text.slice(40)), 20));
  }
}).on('close', () => { if (mode !== 'stubborn') process.exit(0); });
// Ends by itself in the end, so a failed case leaves nothing behind.
if (mode === 'stubborn') setTimeout(() => {}, 30_000);
`;

const REF = 'aka-codex@akasecurity';
const hook = (eventName: string, trustStatus: string, over: object = {}): object => ({
  pluginId: REF,
  eventName,
  enabled: true,
  trustStatus,
  ...over,
});

interface Seen {
  argv: string[];
  cwd: string;
  pid: number;
  seen: string[];
}

let dir: string;
let bin: string;
let home: string;

function serve(hooks: unknown, mode = 'answer'): void {
  writeFileSync(join(bin, 'mode'), mode);
  writeFileSync(
    join(bin, 'answer.json'),
    JSON.stringify({ id: 'ID', result: { data: [{ cwd: '/w', hooks }] } }),
  );
}

const seenByServer = (): Seen => JSON.parse(readFileSync(join(bin, 'seen.json'), 'utf8')) as Seen;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'aka-codex-trust-'));
  bin = join(dir, 'bin');
  home = join(dir, 'home');
  mkdirSync(bin);
  mkdirSync(home);
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
  writeCommandShim(bin, 'codex', SERVER);
  // The host's PATH is left out, and the check below proves the shim is what runs.
  const path = [bin, dirname(process.execPath), ...WINDOWS_SYSTEM_DIRS].join(delimiter);
  vi.stubEnv('PATH', path);
  assertShimResolves(
    'codex',
    { PATH: path, ...WINDOWS_SYSTEM_ENV },
    { shell: SHIM_NEEDS_SHELL, cwd: homedir() },
  );
});

afterEach(() => {
  vi.unstubAllEnvs();
  removeTree(dir);
});

describe('codexHookTrust', () => {
  it('splits the hooks of the plugin into running and off', async () => {
    serve([
      hook('sessionStart', 'trusted'),
      hook('stop', 'managed'),
      hook('preToolUse', 'modified'),
      hook('postToolUse', 'untrusted'),
      hook('userPromptSubmit', 'trusted', { enabled: false }),
    ]);

    expect(await codexHookTrust(REF)).toEqual({
      running: ['SessionStart', 'Stop'],
      off: ['PreToolUse', 'PostToolUse', 'UserPromptSubmit'],
    });
    const { argv, cwd, seen } = seenByServer();
    expect(argv).toEqual(['app-server']);
    expect(seen).toEqual(['initialize', 'initialized', 'hooks/list']);
    // Not the directory the command was typed in, whose hooks are its own.
    expect(realpathSync(cwd)).toBe(realpathSync(home));
  });

  it('leaves out hooks of other plugins and of the user', async () => {
    serve([
      hook('preToolUse', 'trusted'),
      hook('preToolUse', 'untrusted', { pluginId: 'aka-codex@elsewhere' }),
      hook('stop', 'untrusted', { pluginId: null }),
    ]);

    expect(await codexHookTrust(REF)).toEqual({ running: ['PreToolUse'], off: [] });
  });

  // Every row is an answer that says nothing certain about the plugin, so the
  // caller has to hear "unknown" rather than "all hooks run".
  it.each([
    ['no hook of the plugin', [hook('stop', 'trusted', { pluginId: 'other@m' })]],
    ['a trust status it does not know', [hook('stop', 'trusted'), hook('preToolUse', 'expired')]],
    ['a hook without a status', [{ pluginId: REF, eventName: 'stop', enabled: true }]],
    ['a list that is not one', 'none'],
  ])('is unknown for %s', async (_name, hooks) => {
    serve(hooks);
    expect(await codexHookTrust(REF)).toBeNull();
  });

  it('is unknown when the server refuses the method', async () => {
    serve([]);
    writeFileSync(join(bin, 'answer.json'), '{"id":"ID","error":{"code":-32601,"message":"no"}}');
    expect(await codexHookTrust(REF)).toBeNull();
  });

  it.each(['exit', 'garbage'])('is unknown when the server answers with: %s', async (mode) => {
    serve([hook('stop', 'trusted')], mode);
    expect(await codexHookTrust(REF, 1_500)).toBeNull();
  });

  it('gives up on a server that never answers', async () => {
    serve([hook('stop', 'trusted')], 'silent');
    expect(await codexHookTrust(REF, 4_000)).toBeNull();
    // The server was reached and asked, so the limit is what ended the wait.
    expect(seenByServer().seen).toEqual(['initialize']);
  });

  // On Windows the signal reaches the shell in between, not the server.
  it.skipIf(SHIM_NEEDS_SHELL)('ends a server that ignores both ways of stopping it', async () => {
    serve([hook('stop', 'trusted')], 'stubborn');
    expect(await codexHookTrust(REF, 4_000)).toBeNull();
    const { pid } = seenByServer();
    await vi.waitFor(() => {
      expect(() => process.kill(pid, 0)).toThrow('ESRCH');
    }, 5_000);
  });

  // On Windows the shell in between makes the process tree a different one.
  it.skipIf(SHIM_NEEDS_SHELL)('lets the command end while something still holds the pipe', () => {
    serve([hook('stop', 'trusted')], 'holder');
    const module = pathToFileURL(join(import.meta.dirname, '../src/codex-hook-trust.ts')).href;
    const script = `import { codexHookTrust } from ${JSON.stringify(module)};
      console.log(JSON.stringify(await codexHookTrust(${JSON.stringify(REF)}, 1_000)));`;
    const printed = execFileSync(process.execPath, ['--input-type=module', '-e', script], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    expect(printed).toBe('null\n');
    // Throws if the holder is gone, which would mean the command waited for it.
    const holder = Number(readFileSync(join(bin, 'holder'), 'utf8'));
    expect(process.kill(holder, 'SIGKILL')).toBe(true);
  });

  it('is unknown, and does not throw, when the server cannot be started', async () => {
    const file = join(dir, 'not-a-directory');
    writeFileSync(file, '');
    vi.stubEnv('HOME', file);
    vi.stubEnv('USERPROFILE', file);
    expect(await codexHookTrust(REF)).toBeNull();
  });

  it('is unknown when there is no codex on PATH', async () => {
    vi.stubEnv('PATH', home);
    expect(await codexHookTrust(REF)).toBeNull();
  });
});
