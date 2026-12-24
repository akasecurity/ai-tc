import type { ChildProcessByStdio } from 'node:child_process';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import type { Readable, Writable } from 'node:stream';

import { planBareCommand } from '@akasecurity/plugin-sdk/bare-command';

/** The hooks of one Codex plugin, by event name, split by whether Codex runs them. */
export interface CodexHookTrust {
  running: string[];
  /** Not trusted, changed since they were trusted, or switched off. */
  off: string[];
}

const RUNNING = new Set(['trusted', 'managed']);
const OFF = new Set(['untrusted', 'modified']);

const LIST_ID = 2;

/**
 * The longest line that is read, in characters. An answer is one line of about
 * 800 for each hook of every plugin, so this holds some 5,000 hooks.
 */
const MAX_LINE = 4 * 1024 * 1024;

/** How long a server that has answered may take to stop before it is killed. */
const STOP_MS = 500;

/**
 * Ask Codex which hooks of the plugin `ref` (`<plugin>@<marketplace>`) it runs.
 *
 * `codex app-server` answers `hooks/list` over stdin and stdout without a login
 * or a model. It opens connections of its own while it runs, so this is only for
 * a command that is online anyway, never for one that is expected to stay local.
 *
 * Null means unknown: no `codex`, a version without the method, no answer in
 * time, or an answer that does not settle every hook that the installed plugin's
 * hooks file declares. Never throws.
 */
export async function codexHookTrust(
  ref: string,
  timeoutMs = 5_000,
): Promise<CodexHookTrust | null> {
  const answer = await askHooksList(timeoutMs);
  return answer === undefined ? null : readTrust(answer, ref);
}

type Server = ChildProcessByStdio<Writable, Readable, null>;

/**
 * Anchored at the home directory on every platform: a project's own hooks are
 * not asked about, and Windows searches the working directory before PATH.
 */
function startServer(): Server {
  const plan = planBareCommand('codex', ['app-server']);
  return spawn(plan.file, plan.args, {
    ...plan.options,
    cwd: homedir(),
    stdio: ['pipe', 'pipe', 'ignore'],
  });
}

/** The `hooks/list` result, or undefined when none arrived. */
function askHooksList(timeoutMs: number): Promise<unknown> {
  return new Promise((resolve) => {
    let child: Server;
    try {
      child = startServer();
    } catch {
      // Some failures throw here instead of reaching `error`: a file that is no
      // program, or a home directory that is not one.
      resolve(undefined);
      return;
    }
    // Out of file descriptors, Node returns a child without pipes and reports the
    // failure through `error` afterwards.
    if ((child as Partial<Server>).stdin === undefined) {
      child.on('error', () => undefined);
      resolve(undefined);
      return;
    }
    let answer: unknown;
    // The end of its input stops the server, also behind the Windows shell, where
    // the signal reaches only the shell.
    const stop = (signal: NodeJS.Signals): void => {
      clearTimeout(timer);
      child.kill(signal);
      child.stdin.destroy();
      child.stdout.destroy();
    };
    // Does nothing to a server that is gone. With both pipes closed and the child
    // released, one that stays anyway does not keep this process alive. Runs once:
    // a refused signal is an `error` event, which leads back here.
    let finished = false;
    const finish = (): void => {
      if (finished) return;
      finished = true;
      stop('SIGKILL');
      child.unref();
      resolve(answer);
    };
    let timer = setTimeout(finish, timeoutMs);
    const send = (message: object): void => {
      child.stdin.write(`${JSON.stringify(message)}\n`);
    };

    child.on('error', finish);
    child.on('close', finish);
    // A server that is gone before it reads breaks the pipe; `close` reports it.
    child.stdin.on('error', () => undefined);

    let buffered = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      const lines = (buffered + chunk).split('\n');
      buffered = lines.pop() ?? '';
      for (const line of lines) {
        const message = parseObject(line);
        if (message?.id === 1) {
          send({ method: 'initialized' });
          send({ id: LIST_ID, method: 'hooks/list', params: { cwds: [homedir()] } });
        }
        if (message?.id === LIST_ID) {
          answer = message.result;
          // `close` ends the wait. The command that asked ends soon after, so the
          // wait is what makes sure that a server which does not stop is killed.
          stop('SIGTERM');
          // A refused signal has already settled the answer from inside `stop`.
          if (!finished) timer = setTimeout(finish, STOP_MS);
          return;
        }
      }
      if (buffered.length > MAX_LINE) finish();
    });

    send({
      id: 1,
      method: 'initialize',
      params: { clientInfo: { name: 'aka', version: '0' } },
    });
  });
}

function readTrust(answer: unknown, ref: string): CodexHookTrust | null {
  const trust: CodexHookTrust = { running: [], off: [] };
  const files = new Set<string>();
  for (const entry of asArray(asObject(answer)?.data)) {
    for (const item of asArray(asObject(entry)?.hooks)) {
      const hook = asObject(item);
      if (hook?.pluginId !== ref) continue;
      const { eventName, trustStatus, enabled, sourcePath } = hook;
      if (typeof eventName !== 'string' || typeof trustStatus !== 'string') return null;
      if (typeof sourcePath !== 'string') return null;
      files.add(sourcePath);
      // `preToolUse` here is `PreToolUse` in the plugin's hooks file and in /hooks.
      const name = eventName.charAt(0).toUpperCase() + eventName.slice(1);
      if (OFF.has(trustStatus) || enabled === false) trust.off.push(name);
      else if (RUNNING.has(trustStatus)) trust.running.push(name);
      else return null;
    }
  }
  const answered = [...trust.running, ...trust.off];
  if (answered.length === 0) return null;
  const declared = [...files].flatMap(declaredHooks);
  return answered.sort().join() === declared.sort().join() ? trust : null;
}

/**
 * The event name of each handler in a hooks file, once per handler, which is how
 * Codex lists them. `file` is the one Codex read, so it belongs to the installed
 * version of the plugin. Empty when it cannot be read.
 */
function declaredHooks(file: string): string[] {
  let text: string;
  try {
    text = readFileSync(file, 'utf8');
  } catch {
    return [];
  }
  return Object.entries(asObject(parseObject(text)?.hooks) ?? {}).flatMap(([event, groups]) =>
    asArray(groups).flatMap((group) => asArray(asObject(group)?.hooks).map(() => event)),
  );
}

function parseObject(text: string): Record<string, unknown> | undefined {
  try {
    return asObject(JSON.parse(text));
  } catch {
    return undefined;
  }
}

function asObject(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null
    ? (value as Record<string, unknown>)
    : undefined;
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}
