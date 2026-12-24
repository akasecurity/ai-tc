import type { ChildProcessByStdio } from 'node:child_process';
import { spawn } from 'node:child_process';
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
 * Ask Codex which hooks of the plugin `ref` (`<plugin>@<marketplace>`) it runs.
 *
 * `codex app-server` answers `hooks/list` over stdin and stdout without a login
 * or a model. It opens connections of its own while it runs, so this is only for
 * a command that is online anyway, never for one that is expected to stay local.
 *
 * Null means unknown: no `codex`, a version without the method, no answer in
 * time, or an answer that does not settle every hook of the plugin. Never throws.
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
    const finish = (result: unknown, signal: NodeJS.Signals = 'SIGTERM'): void => {
      clearTimeout(timer);
      child.kill(signal);
      // The end of its input stops the server, also behind the Windows shell,
      // where the signal reaches only the shell. With both pipes gone and the
      // child released, one that stays anyway does not keep this process alive.
      child.stdin.destroy();
      child.stdout.destroy();
      child.unref();
      resolve(result);
    };
    const timer = setTimeout(() => {
      finish(undefined, 'SIGKILL');
    }, timeoutMs);
    const send = (message: object): void => {
      child.stdin.write(`${JSON.stringify(message)}\n`);
    };

    child.on('error', () => {
      finish(undefined);
    });
    child.on('close', () => {
      finish(undefined);
    });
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
        if (message?.id === LIST_ID) finish(message.result);
      }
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
  for (const entry of asArray(asObject(answer)?.data)) {
    for (const item of asArray(asObject(entry)?.hooks)) {
      const hook = asObject(item);
      if (hook?.pluginId !== ref) continue;
      const { eventName, trustStatus, enabled } = hook;
      if (typeof eventName !== 'string' || typeof trustStatus !== 'string') return null;
      // `preToolUse` here is `PreToolUse` in the plugin's hooks file and in /hooks.
      const name = eventName.charAt(0).toUpperCase() + eventName.slice(1);
      if (OFF.has(trustStatus) || enabled === false) trust.off.push(name);
      else if (RUNNING.has(trustStatus)) trust.running.push(name);
      else return null;
    }
  }
  return trust.running.length + trust.off.length === 0 ? null : trust;
}

function parseObject(line: string): Record<string, unknown> | undefined {
  try {
    return asObject(JSON.parse(line));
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
