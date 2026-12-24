/**
 * Each hook entry, loaded in-process with a stdin that throws when it is read.
 *
 * The bundle e2e drives the built entries as real processes and reads the
 * tally, where coverage cannot see them. Here the source entries run: the
 * wrapper, its output and the reason are real, and the process edge is not.
 * `spawn` records the counting child it is asked for, and `process.exit` is
 * stubbed because every entry ends in it.
 *
 * Silence is the no-opinion on this host, so each entry must also print nothing.
 */
import type * as NodeChildProcess from 'node:child_process';
import { EventEmitter } from 'node:events';
import { mkdirSync, mkdtempSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { Readable } from 'node:stream';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { runHookEntry } from '../../src/hooks/shared.ts';

/** The script and arguments of every child process asked for. */
const spawned = vi.hoisted((): string[][] => []);
vi.mock('node:child_process', async (importActual) => ({
  ...(await importActual<typeof NodeChildProcess>()),
  spawn: (_command: string, args: readonly string[]) => {
    spawned.push([...args]);
    return Object.assign(new EventEmitter(), { unref: () => undefined });
  },
}));

const realStdin = Object.getOwnPropertyDescriptor(process, 'stdin');
const realArgv = process.argv;

let home: string;
let printed: string[];
let exits: unknown[];

function useStdin(stream: Readable): void {
  Object.defineProperty(process, 'stdin', { configurable: true, value: stream });
}

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'aka-copilot-entry-throws-'));
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
  spawned.length = 0;
  printed = [];
  exits = [];
  vi.spyOn(process, 'exit').mockImplementation(((code?: number) => {
    exits.push(code);
  }) as typeof process.exit);
  vi.spyOn(process.stdout, 'write').mockImplementation(((chunk: string, done?: () => void) => {
    printed.push(chunk);
    done?.();
    return true;
  }) as typeof process.stdout.write);
  // An entry runs when it is loaded, so each case needs a fresh one.
  vi.resetModules();
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  process.argv = realArgv;
  if (realStdin !== undefined) Object.defineProperty(process, 'stdin', realStdin);
  removeTree(home);
});

describe('a Copilot hook entry whose body throws', () => {
  it.each([
    {
      hook: 'session-start',
      reason: 'session-start-threw',
      load: () => import('../../src/hooks/session-start.ts'),
    },
    {
      hook: 'user-prompt-submit',
      reason: 'user-prompt-submit-threw',
      load: () => import('../../src/hooks/user-prompt-submit.ts'),
    },
    {
      hook: 'pre-tool-use',
      reason: 'pre-tool-use-threw',
      load: () => import('../../src/hooks/pre-tool-use.ts'),
    },
    {
      hook: 'post-tool-use',
      reason: 'post-tool-use-threw',
      load: () => import('../../src/hooks/post-tool-use.ts'),
    },
  ])('$hook asks for a count under $reason and prints nothing', async ({ reason, load }) => {
    const stdin = Readable.from([]);
    stdin.setEncoding = () => {
      throw new Error('stdin cannot be read');
    };
    useStdin(stdin);

    await load();

    expect(spawned.map(([script = '', ...rest]) => [basename(script), ...rest])).toEqual([
      ['fail-open-count.js', reason],
    ]);
    expect(printed).toEqual([]);
    expect(exits).toEqual([0]);
  });
});

describe('runHookEntry', () => {
  it('hands the handler the event and stdin, prints its answer, records it and counts nothing', async () => {
    const recordings = join(home, '.aka', 'data', 'hook-recordings');
    mkdirSync(recordings, { recursive: true });
    process.argv = ['node', 'pre-tool-use.js', 'preToolUse'];
    useStdin(Readable.from(['{"toolName":', '"bash"}']));
    const seen: unknown[] = [];
    const deny = { permissionDecision: 'deny', permissionDecisionReason: 'stopped' } as const;

    await runHookEntry((event, stdin) => {
      seen.push([event, stdin]);
      return Promise.resolve(deny);
    }, 'pre-tool-use-threw');

    expect(seen).toEqual([['preToolUse', '{"toolName":"bash"}']]);
    expect(printed.map((text) => JSON.parse(text) as unknown)).toEqual([deny]);
    expect(readdirSync(recordings)).toHaveLength(1);
    expect(spawned).toEqual([]);
    expect(exits).toEqual([0]);
  });
});
