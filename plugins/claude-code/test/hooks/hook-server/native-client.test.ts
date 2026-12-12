// The native hook client (native/hook-client) held to the shell client it stands
// in for: the same variables forwarded, and the same stdout and exit code for the
// same call against a real server. A stand-in `node` takes every call the server
// does not answer, so a fallback shows as its output.
import { spawn, spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';

import { removeTree } from '../../../../../test/helpers/remove-tree.ts';
import {
  CLIENT_GIVE_UP_MS,
  hookClientScript,
} from '../../../src/hooks/hook-server/client-script.ts';
import { PRESENCE_ONLY_ENV, VALUE_ENV } from '../../../src/hooks/hook-server/forwarded-env.ts';
import {
  linkNativeClient,
  nativeClientTarget,
} from '../../../src/hooks/hook-server/native-link.ts';
import { startHookServer } from '../../../src/hooks/hook-server/server.ts';
import type { HookRequest } from '../../../src/hooks/hook-server/wire.ts';
import { MAX_REQUEST_BYTES } from '../../../src/hooks/hook-server/wire.ts';

const REPO_ROOT = fileURLToPath(new URL('../../../../../', import.meta.url));
const CRATE = join(REPO_ROOT, 'native', 'hook-client');
const BINARY = join(CRATE, 'target', 'release', 'hook-client');
const VERSION = '9.9.9';

/** The names a `pub const <name>: &[&str] = &[...]` in the crate lists, in order. */
function rustList(name: string): string[] {
  const source = readFileSync(join(CRATE, 'src', 'forwarded_env.rs'), 'utf8');
  const body = new RegExp(String.raw`pub const ${name}: &\[&str\] = &\[([^\]]*)\];`).exec(
    source,
  )?.[1];
  if (body === undefined) throw new Error(`forwarded_env.rs has no ${name} list`);
  return [...body.matchAll(/"([A-Z][A-Z0-9_]*)"/g)].map((match) => match[1] ?? '');
}

describe('the native client give-up time', () => {
  it('is the shell client one', () => {
    const source = readFileSync(join(CRATE, 'src', 'main.rs'), 'utf8');
    const millis = /const GIVE_UP: Duration = Duration::from_millis\((\d+)\);/.exec(source)?.[1];
    expect(Number(millis)).toBe(CLIENT_GIVE_UP_MS);
  });
});

describe('the native client forwarded variables', () => {
  it('are the shell client lists, in the same order', () => {
    expect(rustList('VALUE_ENV')).toEqual([...VALUE_ENV]);
    expect(rustList('PRESENCE_ONLY_ENV')).toEqual([...PRESENCE_ONLY_ENV]);
  });
});

// Set by the CI legs that build the crate before this suite, so that a missing
// binary fails there instead of skipping the comparison.
// eslint-disable-next-line n/no-process-env -- whether this run is required to compare the built client
const NATIVE_REQUIRED = process.env.AKA_NATIVE_CLIENT_TEST === '1';

const PERL_USABLE =
  process.platform !== 'win32' &&
  spawnSync('sh', ['-c', 'command -v perl >/dev/null 2>&1 && perl -e "use Socket"']).status === 0;
const SKIP_REASON = !PERL_USABLE
  ? 'the shell client it is compared with needs perl and a unix shell'
  : !existsSync(BINARY)
    ? 'native/hook-client/target/release/hook-client is not built (cargo build --release in native/hook-client)'
    : undefined;

const DENY = '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"}}';

interface Outcome {
  stdout: string;
  code: number | null;
}

type Mode = 'native' | 'shell';

describe('the native client build', () => {
  // The flag's promise is that the comparison below ran, so every reason it
  // could skip fails here, not only a missing binary.
  it.runIf(NATIVE_REQUIRED)('is there when the run is required to compare it', () => {
    expect(SKIP_REASON).toBeUndefined();
  });

  it.runIf(existsSync(BINARY))('passes the trial run the hook server links it after', () => {
    const scriptsDir = mkdtempSync(join(tmpdir(), 'aka-nc-link-'));
    try {
      const target = nativeClientTarget(scriptsDir, process.platform, process.arch);
      mkdirSync(dirname(target), { recursive: true });
      symlinkSync(BINARY, target);
      const link = join(scriptsDir, 'hook-client-link');
      expect(
        linkNativeClient({ link, scriptsDir, platform: process.platform, arch: process.arch }),
      ).toBe('linked');
    } finally {
      removeTree(scriptsDir);
    }
  });
});

/**
 * A stand-in server on `socketPath`, in a process of its own: it counts the
 * connections it accepts and either answers each `FALLBACK` once the request
 * ends or never answers at all (the connection stays open after the client
 * closes its sending side).
 */
async function standInServer(
  socketPath: string,
  reply: 'decline' | 'silent',
): Promise<{ connections: () => number; stop: () => Promise<void> }> {
  const answer = reply === 'decline' ? "c.on('end',()=>c.end('FALLBACK\\n'));" : '';
  const child = spawn(
    process.execPath,
    [
      '-e',
      `require('node:net').createServer({allowHalfOpen:true},(c)=>{process.stdout.write('C');c.resume();${answer}}).listen(${JSON.stringify(socketPath)},()=>process.stdout.write('U'))`,
    ],
    { stdio: ['ignore', 'pipe', 'ignore'] },
  );
  let out = '';
  child.stdout.setEncoding('utf8');
  await new Promise<void>((resolve) => {
    child.stdout.on('data', (chunk: string) => {
      out += chunk;
      if (out.includes('U')) resolve();
    });
  });
  return {
    connections: () => out.split('C').length - 1,
    stop: () =>
      new Promise<void>((resolve) => {
        child.once('close', () => {
          resolve();
        });
        child.kill('SIGKILL');
      }),
  };
}

describe('the native client against a real server', () => {
  let root: string;
  let scripts: string;
  let bin: string;
  let cwd: string;
  const homes: string[] = [];
  const stops: (() => Promise<void>)[] = [];

  beforeAll(() => {
    root = mkdtempSync(join(tmpdir(), 'aka-nc-'));
    scripts = join(root, 'scripts');
    bin = join(root, 'bin');
    mkdirSync(scripts);
    mkdirSync(bin);
    writeFileSync(join(scripts, 'hook-client.sh'), hookClientScript(VERSION), { mode: 0o755 });
    // A node that echoes its stdin and exits with AKA_TEST_NODE_EXIT; a server
    // start it is asked for does nothing.
    writeFileSync(
      join(bin, 'node'),
      [
        '#!/bin/sh',
        'case $* in *hook-server.js*) exit 0 ;; esac',
        'printf "NODE:"; cat',
        'exit "${AKA_TEST_NODE_EXIT:-0}"',
        '',
      ].join('\n'),
      { mode: 0o755 },
    );
    // A working directory reached through a symlink, where the shell's PWD and
    // the resolved path differ.
    const real = join(root, 'real-cwd');
    mkdirSync(real);
    cwd = join(root, 'linked-cwd');
    symlinkSync(real, cwd);
  });
  afterEach(async () => {
    for (const stop of stops.splice(0)) await stop();
    for (const home of homes.splice(0)) removeTree(home);
  });
  afterAll(() => {
    removeTree(root);
  });

  function newHome(mode: Mode): string {
    const home = mkdtempSync(join(tmpdir(), 'aka-nc-home-'));
    homes.push(home);
    const run = join(home, '.aka', 'run');
    mkdirSync(run, { recursive: true, mode: 0o700 });
    if (mode === 'native') symlinkSync(BINARY, join(run, `hook-client-${VERSION}`));
    return home;
  }

  async function serve(mode: Mode, seen: HookRequest[]): Promise<string> {
    const home = newHome(mode);
    const running = await startHookServer({
      socketPath: join(home, '.aka', 'run', `hook-${VERSION}.sock`),
      handlers: new Map([
        [
          'pre-tool-use',
          (request: HookRequest) => {
            seen.push(request);
            return Promise.resolve(request.payload.includes('rm -rf') ? DENY : '');
          },
        ],
      ]),
      idleMs: 60_000,
      maxAgeMs: 60_000,
      handlerTimeoutMs: 5_000,
      maxQueued: 4,
      readTimeoutMs: 2_000,
      isStale: () => false,
      dirMode: 0o700,
      onExit: () => undefined,
      log: () => undefined,
      onFailOpen: () => undefined,
    });
    stops.push(() => running.stop('test'));
    return home;
  }

  function runClient(
    mode: Mode,
    home: string,
    payload: string | Buffer,
    env: Record<string, string> = {},
    path = `${bin}:/usr/bin:/bin`,
  ): Promise<Outcome> {
    return new Promise((resolve, reject) => {
      const child = spawn('/bin/sh', [join(scripts, 'hook-client.sh'), 'pre-tool-use'], {
        env: {
          PATH: path,
          HOME: home,
          PWD: cwd,
          ...(mode === 'shell' ? { AKA_NATIVE_CLIENT: '0' } : {}),
          ...env,
        },
        cwd,
        stdio: ['pipe', 'pipe', 'ignore'],
      });
      let stdout = '';
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (chunk: string) => {
        stdout += chunk;
      });
      child.on('error', reject);
      child.on('close', (code) => {
        resolve({ stdout, code });
      });
      child.stdin.end(payload);
    });
  }

  /** Runs one call through each client against a server of its own; returns both outcomes and requests. */
  async function both(
    payload: string | Buffer,
    env: Record<string, string> = {},
  ): Promise<{ native: Outcome; shell: Outcome; seen: Record<Mode, HookRequest[]> }> {
    const seen: Record<Mode, HookRequest[]> = { native: [], shell: [] };
    const native = await runClient('native', await serve('native', seen.native), payload, env);
    const shell = await runClient('shell', await serve('shell', seen.shell), payload, env);
    return { native, shell, seen };
  }

  it('is the client that answers once linked: it needs no perl', async (ctx) => {
    if (SKIP_REASON !== undefined) {
      ctx.skip(SKIP_REASON);
      return;
    }
    const home = await serve('native', []);
    // Only the stand-in node on PATH: the shell client would find no perl or cat.
    const out = await runClient('native', home, '{"command":"rm -rf /"}', {}, bin);
    expect(out).toEqual({ stdout: DENY, code: 0 });
  });

  it('prints the same refusal', async (ctx) => {
    if (SKIP_REASON !== undefined) {
      ctx.skip(SKIP_REASON);
      return;
    }
    const { native, shell } = await both('{"tool_input":{"command":"rm -rf /"}}');
    expect(native).toEqual({ stdout: DENY, code: 0 });
    expect(native).toEqual(shell);
  });

  it('prints the same empty answer and hands the server the same request', async (ctx) => {
    if (SKIP_REASON !== undefined) {
      ctx.skip(SKIP_REASON);
      return;
    }
    const { native, shell, seen } = await both('{"command":"ls é 日本"}\n\n', {
      CLAUDE_CONFIG_DIR: '/home/a/.claude work',
      CLAUDE_CODE_USER_EMAIL: '',
      CLAUDE_CODE_ORGANIZATION_UUID: 'line\nbreak',
      ANTHROPIC_API_KEY: 'sk-do-not-send',
      CLAUDE_CODE_OAUTH_TOKEN: '',
      UNRELATED: 'x',
    });
    expect(native).toEqual({ stdout: '', code: 0 });
    expect(native).toEqual(shell);
    expect(seen.native).toHaveLength(1);
    expect(seen.native).toEqual(seen.shell);
    expect(seen.native[0]?.cwd).toBe(cwd);
    expect(seen.native[0]?.env).toEqual({
      CLAUDE_CONFIG_DIR: '/home/a/.claude work',
      CLAUDE_CODE_USER_EMAIL: '',
      ANTHROPIC_API_KEY: '1',
    });
  });

  // Stdin the host should never send, which the hook still has to survive: each
  // reaches the server as the same request from both clients, and is answered
  // the same way.
  for (const [name, payload] of [
    ['truncated JSON', Buffer.from('{"tool_input":{"command":"l')],
    ['bytes that are not UTF-8', Buffer.from([0xff, 0xfe, 0x80, 0x41, 0x0a])],
    ['an empty payload', Buffer.alloc(0)],
  ] as const) {
    it(`hands the server the same request for ${name}`, async (ctx) => {
      if (SKIP_REASON !== undefined) {
        ctx.skip(SKIP_REASON);
        return;
      }
      const { native, shell, seen } = await both(payload);
      expect(native).toEqual({ stdout: '', code: 0 });
      expect(native).toEqual(shell);
      expect(seen.native).toHaveLength(1);
      expect(seen.native).toEqual(seen.shell);
    });
  }

  // The one stdin byte the two clients treat differently: a shell variable
  // cannot hold NUL, so the shell client drops it and the native client forwards
  // it. Either way the call is answered, and no host sends a raw NUL in JSON.
  it('answers a payload with a NUL byte as the shell client does', async (ctx) => {
    if (SKIP_REASON !== undefined) {
      ctx.skip(SKIP_REASON);
      return;
    }
    const { native, shell, seen } = await both('{"a":"x\u0000y"}');
    expect(native).toEqual({ stdout: '', code: 0 });
    expect(native).toEqual(shell);
    expect(seen.native.map((request) => request.payload)).toEqual(['{"a":"x\u0000y"}']);
    expect(seen.shell.map((request) => request.payload)).toEqual(['{"a":"xy"}']);
  });

  it('runs the node hook, as the shell client does, for a payload the server declines', async (ctx) => {
    if (SKIP_REASON !== undefined) {
      ctx.skip(SKIP_REASON);
      return;
    }
    const payload = JSON.stringify({ command: 'x'.repeat(MAX_REQUEST_BYTES + 1024) });
    const { native, shell } = await both(payload);
    expect(native).toEqual({ stdout: `NODE:${payload}`, code: 0 });
    expect(native).toEqual(shell);
  });

  it('runs the node hook without asking the server again when the server declines', async (ctx) => {
    if (SKIP_REASON !== undefined) {
      ctx.skip(SKIP_REASON);
      return;
    }
    const home = newHome('native');
    const server = await standInServer(
      join(home, '.aka', 'run', `hook-${VERSION}.sock`),
      'decline',
    );
    stops.push(server.stop);
    const out = await runClient('native', home, '{"a":1}');
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(out).toEqual({ stdout: 'NODE:{"a":1}', code: 0 });
    expect(server.connections()).toBe(1);
  });

  it('runs the node hook within one wait when the server accepts and never answers', async (ctx) => {
    if (SKIP_REASON !== undefined) {
      ctx.skip(SKIP_REASON);
      return;
    }
    const home = newHome('native');
    const server = await standInServer(join(home, '.aka', 'run', `hook-${VERSION}.sock`), 'silent');
    stops.push(server.stop);
    const started = Date.now();
    const out = await runClient('native', home, '{"a":1}');
    const elapsed = Date.now() - started;
    expect(out).toEqual({ stdout: 'NODE:{"a":1}', code: 0 });
    expect(elapsed).toBeGreaterThanOrEqual(CLIENT_GIVE_UP_MS);
    // One wait, the client's own, plus the start-up probe and process starts: a
    // second wait would put it past the host's ten-second budget.
    expect(elapsed).toBeLessThan(CLIENT_GIVE_UP_MS + 1_000);
  }, 30_000);

  it('runs the node hook and keeps its exit code when no server is there', async (ctx) => {
    if (SKIP_REASON !== undefined) {
      ctx.skip(SKIP_REASON);
      return;
    }
    const env = { AKA_TEST_NODE_EXIT: '2' };
    const native = await runClient('native', newHome('native'), '{"a":1}', env);
    const shell = await runClient('shell', newHome('shell'), '{"a":1}', env);
    expect(native).toEqual({ stdout: 'NODE:{"a":1}', code: 2 });
    expect(native).toEqual(shell);
  });
});
