// The shell client hooks.json runs, driven under real shells against a real
// server. A stand-in `node` records how it was called, so a fallback is visible
// as a recorded call rather than inferred from the output.
import { spawn, spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { LARGE_INPUT_THRESHOLD_CHARS } from '@akasecurity/plugin-sdk';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';

import { removeTree } from '../../../../../test/helpers/remove-tree.ts';
import { hookClientScript } from '../../../src/hooks/hook-server/client-script.ts';
import type { HookHandler } from '../../../src/hooks/hook-server/server.ts';
import { startHookServer } from '../../../src/hooks/hook-server/server.ts';
import type { HookRequest } from '../../../src/hooks/hook-server/wire.ts';

const VERSION = '9.9.9';

// The client talks to the server through perl; a platform without it runs the
// node hook, which the fallback cases cover without needing it.
const PERL_USABLE =
  process.platform !== 'win32' &&
  spawnSync('sh', ['-c', 'command -v perl >/dev/null 2>&1 && perl -e "use Socket"']).status === 0;
const describeServer = PERL_USABLE ? describe : describe.skip;
const describeUnix = process.platform === 'win32' ? describe.skip : describe;

const SHELLS = ['/bin/sh', '/bin/dash', '/bin/bash'].filter((shell) => existsSync(shell));

let root: string;
let scripts: string;
let bin: string;
let nodeLog: string;
let nodeLogCount = 0;

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'aka-hc-'));
  scripts = join(root, 'scripts');
  bin = join(root, 'bin');
  nodeLog = join(root, 'node-0.log');
  mkdirSync(scripts);
  mkdirSync(bin);
  writeFileSync(join(scripts, 'hook-client.sh'), hookClientScript(VERSION), { mode: 0o755 });
  // A node that logs its arguments and the locale it was given, and echoes stdin.
  // It appends to the log named by the environment it was started with, so a
  // server start that outlives its test lands in that test's log.
  const fakeNode = join(bin, 'node');
  writeFileSync(
    fakeNode,
    [
      '#!/bin/sh',
      `printf '%s|LC_ALL=%s\\n' "$*" "\${LC_ALL-unset}" >> "$AKA_TEST_NODE_LOG"`,
      'case $* in *hook-server.js*) exit 0 ;; esac',
      'printf "NODE:"; cat',
      '',
    ].join('\n'),
    { mode: 0o755 },
  );
  chmodSync(fakeNode, 0o755);
});
// Every client is started as the leader of its own process group, so a shell
// helper it left running (a paused stand-in, a background server start) can be
// killed with it once the case is over.
const groups = new Set<number>();
function reapGroups(): void {
  for (const pgid of groups) {
    try {
      process.kill(-pgid, 'SIGKILL');
    } catch {
      // Already gone.
    }
  }
  groups.clear();
}
afterEach(reapGroups);
afterAll(() => {
  reapGroups();
  removeTree(root);
});

interface Outcome {
  stdout: string;
  code: number | null;
}

function runClient(options: {
  shell: string;
  home: string;
  payload: string;
  env?: Record<string, string | undefined>;
  path?: string;
  cwd?: string;
  hook?: string;
  /** Arguments after the hook name, as the native client passes when it hands a call back. */
  args?: string[];
}): Promise<Outcome> {
  return new Promise((resolve, reject) => {
    const env: Record<string, string> = {
      PATH: options.path ?? `${bin}:/usr/bin:/bin`,
      HOME: options.home,
      AKA_TEST_NODE_LOG: nodeLog,
    };
    for (const [key, value] of Object.entries(options.env ?? {})) {
      if (value !== undefined) env[key] = value;
    }
    const argv = [
      join(scripts, 'hook-client.sh'),
      options.hook ?? 'pre-tool-use',
      ...(options.args ?? []),
    ];
    const child = spawn(options.shell, argv, {
      env,
      cwd: options.cwd ?? tmpdir(),
      stdio: ['pipe', 'pipe', 'ignore'],
      detached: true,
    });
    if (child.pid !== undefined) groups.add(child.pid);
    let stdout = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      stdout += chunk;
    });
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ stdout, code });
    });
    child.stdin.end(options.payload);
  });
}

const readNodeLog = (): string => (existsSync(nodeLog) ? readFileSync(nodeLog, 'utf8') : '');
const resetNodeLog = (): void => {
  nodeLogCount += 1;
  nodeLog = join(root, `node-${String(nodeLogCount)}.log`);
  writeFileSync(nodeLog, '');
};

describeUnix.each(SHELLS)('the hook client under %s without a server', (shell) => {
  const homes: string[] = [];
  afterEach(() => {
    for (const home of homes.splice(0)) removeTree(home);
  });
  const newHome = (): string => {
    const home = mkdtempSync(join(tmpdir(), 'aka-hc-home-'));
    homes.push(home);
    return home;
  };

  it('runs the node hook with the payload byte for byte, and starts a server for the next call', async () => {
    resetNodeLog();
    const home = newHome();
    const payload = '{"command":"echo héllo\\n日本語"}\n\n';
    const out = await runClient({ shell, home, payload });
    expect(out).toEqual({ stdout: `NODE:${payload}`, code: 0 });
    await new Promise((resolve) => setTimeout(resolve, 200));
    const log = readNodeLog();
    expect(log).toContain(`${join(scripts, 'pre-tool-use.js')}|`);
    expect(log).toContain('hook-server.js --daemonize');
    expect(existsSync(join(home, '.aka', 'run', `hook-${VERSION}.starting`))).toBe(true);
  });

  it('starts only one server for a burst of calls', async () => {
    resetNodeLog();
    const home = newHome();
    await Promise.all([1, 2, 3].map(() => runClient({ shell, home, payload: '{}' })));
    await new Promise((resolve) => setTimeout(resolve, 200));
    const starts = readNodeLog()
      .split('\n')
      .filter((l) => l.includes('--daemonize'));
    // A second start names its cause: the node log and what the run folder holds.
    const run = join(home, '.aka', 'run');
    const held = existsSync(run) ? readdirSync(run).join(' ') : 'no run folder';
    expect(starts, `node log:\n${readNodeLog()}\nrun folder: ${held}`).toHaveLength(1);
  });

  it('starts one server for a burst even when the system mkdir reports success to every caller', async () => {
    resetNodeLog();
    const home = newHome();
    // uutils mkdir (the default on Ubuntu 26.04) does this when calls race.
    const fake = join(home, 'fake-bin');
    mkdirSync(fake);
    writeFileSync(
      join(fake, 'mkdir'),
      ['#!/bin/sh', 'for a; do d=$a; done', '/bin/mkdir -p "$d"', ''].join('\n'),
      { mode: 0o755 },
    );
    const path = `${fake}:${bin}:/usr/bin:/bin`;
    await Promise.all([1, 2, 3].map(() => runClient({ shell, home, payload: '{}', path })));
    await new Promise((resolve) => setTimeout(resolve, 200));
    const starts = readNodeLog()
      .split('\n')
      .filter((l) => l.includes('--daemonize'));
    expect(starts).toHaveLength(1);
  });

  it('starts no second server when a call takes the lock after the first server released it', async () => {
    resetNodeLog();
    const home = newHome();
    const run = join(home, '.aka', 'run');
    const lock = join(run, `hook-${VERSION}.starting`);
    const sock = join(run, `hook-${VERSION}.sock`);
    const held = join(home, 'held');
    const go = join(home, 'go');
    // A node whose server start listens on the socket and releases the lock, as
    // the real one does, and a mkdir that pauses one call between its probe and
    // its lock attempt.
    const fake = join(home, 'fake-bin');
    mkdirSync(fake);
    writeFileSync(
      join(fake, 'node'),
      [
        '#!/bin/sh',
        `printf '%s|LC_ALL=%s\\n' "$*" "\${LC_ALL-unset}" >> "$AKA_TEST_NODE_LOG"`,
        'case $* in *hook-server.js*)',
        `  exec perl -e 'use Socket;socket(S,PF_UNIX,SOCK_STREAM,0);bind(S,sockaddr_un($ARGV[0]));listen(S,5);rmdir $ARGV[1];$SIG{ALRM}=sub{exit 0};alarm 3;sleep 3' "$HOME/.aka/run/hook-${VERSION}.sock" "$HOME/.aka/run/hook-${VERSION}.starting" ;;`,
        'esac',
        'printf "NODE:"; cat',
        '',
      ].join('\n'),
      { mode: 0o755 },
    );
    writeFileSync(
      join(fake, 'mkdir'),
      [
        '#!/bin/sh',
        'if [ "$1" = -p ] && [ -n "$AKA_TEST_HOLD" ]; then',
        '  : > "$AKA_TEST_HELD"',
        '  n=0',
        '  until [ -e "$AKA_TEST_GO" ] || [ "$n" -ge 250 ]; do sleep 0.02; n=$((n + 1)); done',
        'fi',
        'exec /bin/mkdir "$@"',
        '',
      ].join('\n'),
      { mode: 0o755 },
    );
    const path = `${fake}:/usr/bin:/bin`;
    const slow = runClient({
      shell,
      home,
      payload: '{}',
      path,
      env: { AKA_TEST_HOLD: '1', AKA_TEST_HELD: held, AKA_TEST_GO: go },
    });
    const until = async (done: () => boolean): Promise<void> => {
      for (let i = 0; i < 500 && !done(); i++) await new Promise((r) => setTimeout(r, 20));
    };
    await until(() => existsSync(held));
    await runClient({ shell, home, payload: '{}', path });
    await until(() => existsSync(sock) && !existsSync(lock));
    writeFileSync(go, '');
    await slow;
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(
      readNodeLog()
        .split('\n')
        .filter((l) => l.includes('--daemonize')),
    ).toHaveLength(1);
  });

  it('removes a start lock a server never released, without starting one on that call', async () => {
    resetNodeLog();
    const home = newHome();
    const lock = join(home, '.aka', 'run', `hook-${VERSION}.starting`);
    mkdirSync(lock, { recursive: true });
    const old = new Date(Date.now() - 5 * 60_000);
    utimesSync(lock, old, old);
    await runClient({ shell, home, payload: '{}' });
    expect(existsSync(lock)).toBe(false);
    expect(readNodeLog()).not.toContain('--daemonize');
  });

  it('starts nothing when the second probe times out, keeps the lock until it ages out, then starts one', async () => {
    resetNodeLog();
    const home = newHome();
    const lock = join(home, '.aka', 'run', `hook-${VERSION}.starting`);
    // A perl whose 1 s probe alarm fires (exit 2), as a probe starved of CPU
    // would; every other perl call, the lock included, runs the real one.
    const fake = join(home, 'fake-bin');
    mkdirSync(fake);
    writeFileSync(
      join(fake, 'perl'),
      ['#!/bin/sh', 'case $2 in *"alarm 1;"*) exit 2 ;; esac', 'exec /usr/bin/perl "$@"', ''].join(
        '\n',
      ),
      { mode: 0o755 },
    );
    const slowPath = `${fake}:${bin}:/usr/bin:/bin`;
    const daemonizes = (): number =>
      readNodeLog()
        .split('\n')
        .filter((l) => l.includes('--daemonize')).length;

    // The timed-out probe is no answer: no server starts, and the lock stays held.
    await runClient({ shell, home, payload: '{}', path: slowPath });
    expect(daemonizes()).toBe(0);
    expect(existsSync(lock)).toBe(true);

    // A fresh lock suppresses every start, however many calls come.
    await runClient({ shell, home, payload: '{}', path: slowPath });
    expect(daemonizes()).toBe(0);
    expect(existsSync(lock)).toBe(true);

    // Once it is over a minute old the next call reclaims it, still starting nothing...
    const old = new Date(Date.now() - 5 * 60_000);
    utimesSync(lock, old, old);
    await runClient({ shell, home, payload: '{}', path: slowPath });
    expect(existsSync(lock)).toBe(false);
    expect(daemonizes()).toBe(0);

    // ...and the call after that starts the one server.
    await runClient({ shell, home, payload: '{}' });
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(daemonizes()).toBe(1);
  });

  it('puts the caller locale back before node starts', async () => {
    resetNodeLog();
    const home = newHome();
    await runClient({ shell, home, payload: '{}', env: { LC_ALL: 'en_US.UTF-8' } });
    await runClient({ shell, home, payload: '{}' });
    const calls = readNodeLog()
      .split('\n')
      .filter((l) => l.includes('pre-tool-use.js'));
    expect(calls[0]).toContain('LC_ALL=en_US.UTF-8');
    expect(calls[1]).toContain('LC_ALL=unset');
  });

  it('runs the node hook when AKA_HOOK_SERVER=0, and starts nothing', async () => {
    resetNodeLog();
    const home = newHome();
    const out = await runClient({ shell, home, payload: '{"a":1}', env: { AKA_HOOK_SERVER: '0' } });
    expect(out.stdout).toBe('NODE:{"a":1}');
    expect(readNodeLog()).not.toContain('--daemonize');
    expect(existsSync(join(home, '.aka'))).toBe(false);
  });

  it('runs the node hook when perl is not installed, and starts nothing', async () => {
    resetNodeLog();
    const home = newHome();
    // A PATH with the few tools the script uses and no perl.
    const lean = mkdtempSync(join(tmpdir(), 'aka-hc-lean-'));
    homes.push(lean);
    for (const tool of ['cat', 'mkdir', 'rmdir', 'find']) {
      const found = spawnSync('sh', ['-c', `command -v ${tool}`], {
        encoding: 'utf8',
      }).stdout.trim();
      if (found) symlinkSync(found, join(lean, tool));
    }
    symlinkSync(join(bin, 'node'), join(lean, 'node'));
    const out = await runClient({ shell, home, payload: '{"a":1}', path: lean });
    expect(out.stdout).toBe('NODE:{"a":1}');
    expect(readNodeLog()).not.toContain('--daemonize');
  });

  it('runs the node hook when HOME is unset', async () => {
    resetNodeLog();
    const out = await new Promise<Outcome>((resolve) => {
      const child = spawn(shell, [join(scripts, 'hook-client.sh'), 'pre-tool-use'], {
        env: { PATH: `${bin}:/usr/bin:/bin`, AKA_TEST_NODE_LOG: nodeLog },
        stdio: ['pipe', 'pipe', 'ignore'],
      });
      let stdout = '';
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (c: string) => {
        stdout += c;
      });
      child.on('close', (code) => {
        resolve({ stdout, code });
      });
      child.stdin.end('{}');
    });
    expect(out).toEqual({ stdout: 'NODE:{}', code: 0 });
  });
});

describeServer.each(SHELLS)('the hook client under %s with a server', (shell) => {
  const stops: (() => Promise<void>)[] = [];
  const homes: string[] = [];
  afterEach(async () => {
    for (const stop of stops.splice(0)) await stop();
    for (const home of homes.splice(0)) removeTree(home);
  });

  async function serve(handler: HookHandler, hook = 'pre-tool-use'): Promise<string> {
    const home = mkdtempSync(join(tmpdir(), 'aka-hc-srv-'));
    homes.push(home);
    const dir = join(home, '.aka', 'run');
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const running = await startHookServer({
      socketPath: join(dir, `hook-${VERSION}.sock`),
      handlers: new Map([[hook, handler]]),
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

  it('prints the server answer and never starts node', async () => {
    resetNodeLog();
    const home = await serve(() =>
      Promise.resolve('{"hookSpecificOutput":{"permissionDecision":"deny"}}'),
    );
    const out = await runClient({ shell, home, payload: '{"tool_name":"Bash"}' });
    expect(out).toEqual({
      stdout: '{"hookSpecificOutput":{"permissionDecision":"deny"}}',
      code: 0,
    });
    expect(readNodeLog()).toBe('');
  });

  it('prints nothing for an OK answer with nothing in it', async () => {
    resetNodeLog();
    const home = await serve(() => Promise.resolve(''));
    expect(await runClient({ shell, home, payload: '{}' })).toEqual({ stdout: '', code: 0 });
    expect(readNodeLog()).toBe('');
  });

  it('hands the server the payload exactly, multi-byte text and newlines included', async () => {
    const seen: HookRequest[] = [];
    const home = await serve((request) => {
      seen.push(request);
      return Promise.resolve('');
    });
    const payload = '{"command":"echo héllo \\\\ \\"q\\" 日本語"}\n  second line\n';
    await runClient({ shell, home, payload });
    expect(seen[0]?.payload).toBe(payload);
  });

  it('forwards the working directory and the named variables, and a marker for credentials', async () => {
    const seen: HookRequest[] = [];
    const home = await serve((request) => {
      seen.push(request);
      return Promise.resolve('');
    });
    const cwd = mkdtempSync(join(tmpdir(), 'aka-hc-cwd-'));
    homes.push(cwd);
    await runClient({
      shell,
      home,
      payload: '{}',
      cwd,
      env: {
        CLAUDE_CODE_BRIDGE_SESSION_ID: 'session_abc',
        CLAUDE_CONFIG_DIR: '/home/a/.claude work',
        ANTHROPIC_API_KEY: 'sk-ant-do-not-send',
        CLAUDE_CODE_OAUTH_TOKEN: '',
        UNRELATED: 'x',
      },
    });
    const request = seen[0];
    expect(request?.cwd).toBeDefined();
    expect(request?.env).toEqual({
      CLAUDE_CODE_BRIDGE_SESSION_ID: 'session_abc',
      CLAUDE_CONFIG_DIR: '/home/a/.claude work',
      ANTHROPIC_API_KEY: '1',
    });
    expect(JSON.stringify(request)).not.toContain('sk-ant-do-not-send');
  });

  it('runs the node hook when the server declines the request', async () => {
    resetNodeLog();
    const home = await serve(() => Promise.resolve('unused'));
    // Larger than the server takes: it answers FALLBACK and the client runs node.
    const payload = JSON.stringify({ command: 'x'.repeat(300 * 1024) });
    const out = await runClient({ shell, home, payload });
    expect(out.stdout).toBe(`NODE:${payload}`);
    expect(readNodeLog()).not.toContain('--daemonize');
  });

  it('runs the node hook for a prompt payload at the large-input threshold, without asking the server', async () => {
    resetNodeLog();
    const seen: number[] = [];
    const home = await serve((request) => {
      seen.push(request.payload.length);
      return Promise.resolve('served');
    }, 'user-prompt-submit');
    // Padded to an exact byte count; the payload's own length can only be at
    // least the prompt's, so every prompt the bounded scan would take is here.
    const sized = (bytes: number): string => {
      const head = '{"prompt":"';
      return `${head}${'p'.repeat(bytes - head.length - 2)}"}`;
    };
    const large = sized(LARGE_INPUT_THRESHOLD_CHARS);
    const out = await runClient({ shell, home, payload: large, hook: 'user-prompt-submit' });
    expect(out.stdout).toBe(`NODE:${large}`);
    expect(seen).toEqual([]);
    const under = sized(LARGE_INPUT_THRESHOLD_CHARS - 1);
    const served = await runClient({ shell, home, payload: under, hook: 'user-prompt-submit' });
    expect(served.stdout).toBe('served');
    expect(seen).toEqual([LARGE_INPUT_THRESHOLD_CHARS - 1]);
    // A tool call of the same size still goes to the server, which supplies credentials.
    const tool = await serve(() => Promise.resolve('tool served'));
    expect((await runClient({ shell, home: tool, payload: large })).stdout).toBe('tool served');
  });
  it.each(['declined', 'unanswered'])(
    'does not send a call the native client hands back as %s to the server again',
    async (outcome) => {
      resetNodeLog();
      let calls = 0;
      const home = await serve(() => {
        calls += 1;
        return Promise.resolve('{"unused":true}');
      });
      const out = await runClient({ shell, home, payload: '{"a":1}', args: [outcome] });
      await new Promise((resolve) => setTimeout(resolve, 200));
      expect(out).toEqual({ stdout: 'NODE:{"a":1}', code: 0 });
      expect(calls).toBe(0);
      // The server answers the start-up probe, so none is started beside it.
      expect(readNodeLog()).not.toContain('--daemonize');
    },
  );

  it('runs the node hook and tries to start a server when the socket is dead', async () => {
    resetNodeLog();
    const home = mkdtempSync(join(tmpdir(), 'aka-hc-dead-'));
    homes.push(home);
    const dir = join(home, '.aka', 'run');
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    // A socket file nothing listens on: a server that is killed outright leaves its file behind.
    const socketFile = join(dir, `hook-${VERSION}.sock`);
    const dying = spawn(
      process.execPath,
      [
        '-e',
        `require('node:net').createServer().listen(${JSON.stringify(socketFile)},()=>console.log('up'))`,
      ],
      { stdio: ['ignore', 'pipe', 'ignore'] },
    );
    await new Promise<void>((resolve) => {
      dying.stdout.once('data', () => {
        resolve();
      });
    });
    dying.kill('SIGKILL');
    await new Promise((resolve) => dying.once('close', resolve));
    expect(existsSync(socketFile)).toBe(true);
    const out = await runClient({ shell, home, payload: '{"a":1}' });
    expect(out.stdout).toBe('NODE:{"a":1}');
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(readNodeLog()).toContain('--daemonize');
  });
});

describeUnix.each(SHELLS)('the hook client under %s with a native client linked', (shell) => {
  const homes: string[] = [];
  afterEach(() => {
    for (const home of homes.splice(0)) removeTree(home);
  });
  // A stand-in native client that prints the arguments it was given, then its stdin.
  const homeWithLink = (link: 'executable' | 'not-executable' | 'dangling' | 'none'): string => {
    const home = mkdtempSync(join(tmpdir(), 'aka-hc-nat-'));
    homes.push(home);
    const run = join(home, '.aka', 'run');
    mkdirSync(run, { recursive: true, mode: 0o700 });
    const path = join(run, `hook-client-${VERSION}`);
    if (link === 'dangling') {
      symlinkSync(join(home, 'gone', 'hook-client'), path);
    } else if (link !== 'none') {
      writeFileSync(path, '#!/bin/sh\nprintf \'NATIVE:%s|%s|%s|\' "$1" "$2" "$3"\ncat\n', {
        mode: link === 'executable' ? 0o755 : 0o644,
      });
    }
    return home;
  };

  it('hands the call to the native client with the hook, the script folder and the socket', async () => {
    resetNodeLog();
    const home = homeWithLink('executable');
    const out = await runClient({ shell, home, payload: '{"a":1}\n' });
    expect(out).toEqual({
      stdout: `NATIVE:pre-tool-use|${scripts}|${join(home, '.aka', 'run', `hook-${VERSION}.sock`)}|{"a":1}\n`,
      code: 0,
    });
    expect(readNodeLog()).toBe('');
  });

  it('hands the native client the caller locale unchanged', async () => {
    const home = homeWithLink('none');
    // The stand-in reads its whole input first, as the native client does; one
    // that exits without reading it can close the pipe while the payload is
    // still being written.
    writeFileSync(
      join(home, '.aka', 'run', `hook-client-${VERSION}`),
      '#!/bin/sh\ncat >/dev/null\nprintf \'LC_ALL=%s\' "${LC_ALL-unset}"\n',
      { mode: 0o755 },
    );
    const set = await runClient({ shell, home, payload: '{}', env: { LC_ALL: 'en_US.UTF-8' } });
    expect(set.stdout).toBe('LC_ALL=en_US.UTF-8');
    const unset = await runClient({ shell, home, payload: '{}' });
    expect(unset.stdout).toBe('LC_ALL=unset');
  });

  it('skips the native client when AKA_NATIVE_CLIENT=0', async () => {
    resetNodeLog();
    const home = homeWithLink('executable');
    const out = await runClient({ shell, home, payload: '{}', env: { AKA_NATIVE_CLIENT: '0' } });
    expect(out.stdout).toBe('NODE:{}');
  });

  it('skips the native client when AKA_HOOK_SERVER=0', async () => {
    resetNodeLog();
    const home = homeWithLink('executable');
    const out = await runClient({ shell, home, payload: '{}', env: { AKA_HOOK_SERVER: '0' } });
    expect(out.stdout).toBe('NODE:{}');
    expect(readNodeLog()).not.toContain('--daemonize');
  });

  it.each(['none', 'dangling', 'not-executable'] as const)(
    'runs as before when the link is %s',
    async (link) => {
      resetNodeLog();
      const home = homeWithLink(link);
      const out = await runClient({ shell, home, payload: '{}' });
      expect(out).toEqual({ stdout: 'NODE:{}', code: 0 });
    },
  );
});

describe('the generated script', () => {
  it('refuses a plugin version that could change the script', () => {
    expect(() => hookClientScript('1.0.0"; rm -rf ~; "')).toThrow('unusable plugin version');
    expect(() => hookClientScript('')).toThrow('unusable plugin version');
  });

  it('names the socket and the native client link for the version it was built for', () => {
    expect(hookClientScript('1.2.3')).toContain('$HOME/.aka/run/hook-client-1.2.3;');
    expect(hookClientScript('1.2.3')).toContain('hook-1.2.3.sock');
    expect(hookClientScript('1.2.3')).toContain('hook-1.2.3.starting');
  });
});
