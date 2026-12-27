import { ChildProcess, execFileSync } from 'node:child_process';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
} from 'node:fs';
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
const stays = mode === 'stubborn' || mode === 'answer-and-stay';
if (stays) process.on('SIGTERM', () => {});
const seen = [];
require('node:readline').createInterface({ input: process.stdin }).on('line', (line) => {
  const m = JSON.parse(line);
  seen.push(m.method);
  writeFileSync(join(__dirname, 'seen.json'), JSON.stringify({ argv: process.argv.slice(2), cwd: process.cwd(), pid: process.pid, seen }));
  if (mode === 'silent' || mode === 'stubborn' || mode === 'holder') return;
  // One line without an end, longer than any real answer, and then nothing more.
  if (mode === 'endless') { process.stdout.write('x'.repeat(5 * 1024 * 1024)); return; }
  if (mode === 'garbage') { process.stdout.write('not json\\n'); return; }
  if (m.method === 'initialize') process.stdout.write(JSON.stringify({ id: m.id, result: {} }) + '\\n');
  if (m.method === 'hooks/list') {
    process.stdout.write(JSON.stringify({ method: 'some/notification', params: {} }) + '\\n');
    const text = readFileSync(join(__dirname, 'answer.json'), 'utf8').replace('"ID"', String(m.id)) + '\\n';
    // Two writes, so one answer arrives split across chunks.
    process.stdout.write(text.slice(0, 40), () => setTimeout(() => process.stdout.write(text.slice(40)), 20));
  }
}).on('close', () => { if (!stays) process.exit(0); });
// Ends by itself in the end, so a failed case leaves nothing behind.
if (stays) setTimeout(() => {}, 30_000);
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

function serve(hooks: object[] | string, mode = 'answer'): void {
  writeFileSync(join(bin, 'mode'), mode);
  // Codex names the hooks file of the installed plugin with each hook.
  const sourcePath = join(dir, 'hooks.json');
  const listed = typeof hooks === 'string' ? hooks : hooks.map((h) => ({ sourcePath, ...h }));
  writeFileSync(
    join(bin, 'answer.json'),
    JSON.stringify({ id: 'ID', result: { data: [{ cwd: '/w', hooks: listed }] } }),
  );
}

/** The hooks file of the installed plugin: how many handlers it has for each event. */
function declare(handlers: Record<string, number>): void {
  const hooks = Object.fromEntries(
    Object.entries(handlers).map(([event, count]) => [
      event,
      Array.from({ length: count }, () => ({ hooks: [{ type: 'command', command: 'node x.js' }] })),
    ]),
  );
  writeFileSync(join(dir, 'hooks.json'), JSON.stringify({ hooks }));
}

const seenByServer = (): Seen => JSON.parse(readFileSync(join(bin, 'seen.json'), 'utf8')) as Seen;

/** What a command that asks and then ends prints. */
function askInOwnProcess(timeoutMs: number): string {
  const module = pathToFileURL(join(import.meta.dirname, '../src/codex-hook-trust.ts')).href;
  const script = `import { codexHookTrust } from ${JSON.stringify(module)};
    console.log(JSON.stringify(await codexHookTrust(${JSON.stringify(REF)}, ${String(timeoutMs)})));`;
  return execFileSync(process.execPath, ['--input-type=module', '-e', script], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  });
}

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
    declare({ SessionStart: 1, UserPromptSubmit: 1, PreToolUse: 1, PostToolUse: 1, Stop: 1 });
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
    declare({ PreToolUse: 1 });
    serve([
      hook('preToolUse', 'trusted'),
      hook('preToolUse', 'untrusted', { pluginId: 'aka-codex@elsewhere' }),
      hook('stop', 'untrusted', { pluginId: null }),
    ]);

    expect(await codexHookTrust(REF)).toEqual({ running: ['PreToolUse'], off: [] });
  });

  it('is unknown when the answer lacks a hook of the installed plugin', async () => {
    declare({ PreToolUse: 1, Stop: 1 });
    serve([hook('stop', 'trusted')]);
    expect(await codexHookTrust(REF)).toBeNull();
  });

  it('counts each handler of an event', async () => {
    declare({ PreToolUse: 2 });
    serve([hook('preToolUse', 'trusted')]);
    expect(await codexHookTrust(REF)).toBeNull();

    serve([hook('preToolUse', 'trusted'), hook('preToolUse', 'trusted')]);
    expect(await codexHookTrust(REF)).toEqual({ running: ['PreToolUse', 'PreToolUse'], off: [] });
  });

  it.each([
    ['is missing', undefined],
    ['is not JSON', '{'],
    ['has another shape', '{"hooks":{"Stop":[null,{"hooks":"x"}]}}'],
  ])('is unknown when the hooks file of the plugin %s', async (_name, text) => {
    if (text !== undefined) writeFileSync(join(dir, 'hooks.json'), text);
    serve([hook('stop', 'trusted')]);
    expect(await codexHookTrust(REF)).toBeNull();
  });

  it('reads an answer with the hooks of very many plugins', async () => {
    declare({ Stop: 1 });
    const other = hook('stop', 'trusted', { pluginId: 'other@m', command: 'x'.repeat(1_000) });
    serve([...Array.from({ length: 2_000 }, () => other), hook('stop', 'trusted')]);
    expect(statSync(join(bin, 'answer.json')).size).toBeGreaterThan(2_000_000);
    expect(await codexHookTrust(REF)).toEqual({ running: ['Stop'], off: [] });
  });

  it('gives up on a line without an end before the time is over', async () => {
    declare({ Stop: 1 });
    serve([hook('stop', 'trusted')], 'endless');
    // Far beyond the limit of this case, so only the length can end the wait.
    expect(await codexHookTrust(REF, 600_000)).toBeNull();
    expect(seenByServer().seen).toEqual(['initialize']);
  });

  // Every row is an answer that says nothing certain about the plugin, so the
  // caller has to hear "unknown" rather than "all hooks run".
  it.each<[string, object[] | string, Record<string, number>?]>([
    ['no hook of the plugin', [hook('stop', 'trusted', { pluginId: 'other@m' })]],
    [
      'a trust status it does not know',
      [hook('stop', 'trusted'), hook('preToolUse', 'expired')],
      { Stop: 1, PreToolUse: 1 },
    ],
    ['a hook without a status', [{ pluginId: REF, eventName: 'stop', enabled: true }]],
    ['a hook without its hooks file', [hook('stop', 'trusted', { sourcePath: null })]],
    ['a list that is not one', 'none'],
  ])('is unknown for %s', async (_name, hooks, handlers = { Stop: 1 }) => {
    // What the answer lists, so that a missing hook is not the reason.
    declare(handlers);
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

  // Run as a command of its own, because what has to be gone is the server after
  // that command has ended. On Windows the signal reaches only the shell.
  it.skipIf(SHIM_NEEDS_SHELL)('ends a server that answers and then does not stop', async () => {
    declare({ Stop: 1 });
    serve([hook('stop', 'trusted')], 'answer-and-stay');
    expect(askInOwnProcess(10_000)).toBe('{"running":["Stop"],"off":[]}\n');
    const { pid, seen } = seenByServer();
    expect(seen).toContain('hooks/list');
    await vi.waitFor(() => {
      expect(() => process.kill(pid, 0)).toThrow('ESRCH');
    }, 5_000);
  });

  // On Windows the shell in between makes the process tree a different one.
  it.skipIf(SHIM_NEEDS_SHELL)('lets the command end while something still holds the pipe', () => {
    serve([hook('stop', 'trusted')], 'holder');
    expect(askInOwnProcess(1_000)).toBe('null\n');
    // Throws if the holder is gone, which would mean the command waited for it.
    const holder = Number(readFileSync(join(bin, 'holder'), 'utf8'));
    expect(process.kill(holder, 'SIGKILL')).toBe(true);
  });

  // Node reports a refused signal as an `error` event, from inside `kill()`.
  it('keeps the answer when the system refuses to signal the server', async () => {
    declare({ Stop: 1 });
    serve([hook('stop', 'trusted')]);
    const kill = vi.spyOn(ChildProcess.prototype, 'kill').mockImplementation(function (
      this: ChildProcess,
    ) {
      this.emit('error', new Error('kill EPERM'));
      return false;
    });
    try {
      expect(await codexHookTrust(REF)).toEqual({ running: ['Stop'], off: [] });
    } finally {
      kill.mockRestore();
    }
  });

  // A timer armed after the answer would keep a command from ending until it ran out.
  it('arms no further timer once a refused signal has settled the answer', async () => {
    declare({ Stop: 1 });
    serve([hook('stop', 'trusted')]);
    const kill = vi.spyOn(ChildProcess.prototype, 'kill').mockImplementation(function (
      this: ChildProcess,
    ) {
      this.emit('error', new Error('kill EPERM'));
      return false;
    });
    const armed = vi.spyOn(globalThis, 'setTimeout');
    try {
      await codexHookTrust(REF);
      // The one timer is the limit on the wait for the answer.
      expect(armed).toHaveBeenCalledTimes(1);
    } finally {
      armed.mockRestore();
      kill.mockRestore();
    }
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
