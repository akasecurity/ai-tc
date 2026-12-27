import { execFileSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { openLocalDatabase } from '@akasecurity/persistence';
import { dataDir, handoffPrompt } from '@akasecurity/plugin-sdk';
import { HandoffAttributes, SOURCE_TOOL } from '@akasecurity/schema';
import type { MockInstance } from 'vitest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import type { HandoffDeps, HandoffSpawn } from '../../src/commands/handoff.ts';
import { runHandoff } from '../../src/commands/handoff.ts';

// Assembled at run time so this file holds no literal secret.
const AWS_KEY = ['AKIA', 'IOSFODNN7', 'EXAMPLE'].join('');

const CLAUDE_SESSION = '0b6f2c1e-1111-4222-8333-444455556666';
const CODEX_SESSION = '019a0000-aaaa-7bbb-8ccc-ddddeeeeffff';

let root: string;
let base: string;
let userHome: string;
let repo: string;
let stdout: MockInstance<typeof process.stdout.write>;
let stderr: MockInstance<typeof process.stderr.write>;
let seconds = 0;

const out = (): string => stdout.mock.calls.map((c) => String(c[0])).join('');
const err = (): string => stderr.mock.calls.map((c) => String(c[0])).join('');

const jsonl = (records: readonly unknown[]): string =>
  `${records.map((r) => JSON.stringify(r)).join('\n')}\n`;

// Writes `text` and stamps it one second newer than the file written before it.
function writeAged(path: string, text: string): void {
  writeFileSync(path, text);
  seconds += 1;
  const at = new Date(Date.parse('2026-01-05T10:00:00.000Z') + seconds * 1000);
  utimesSync(path, at, at);
}

// A Claude Code transcript under the user's home, in the shape that host writes.
function claudeTranscript(sessionId: string, cwd: string, prompt: string): string {
  const record = (type: 'user' | 'assistant', content: unknown): object => ({
    parentUuid: null,
    isSidechain: false,
    type,
    message: { role: type, content },
    timestamp: '2026-01-05T10:00:00.000Z',
    cwd,
    sessionId,
  });
  const dir = join(userHome, '.claude', 'projects', '-work');
  mkdirSync(dir, { recursive: true });
  const path = join(dir, `${sessionId}.jsonl`);
  writeAged(
    path,
    jsonl([
      record('user', prompt),
      record('assistant', [{ type: 'text', text: 'Working on it.' }]),
      record('assistant', [
        { type: 'tool_use', id: 'toolu_1', name: 'Write', input: { file_path: join(cwd, 'a.ts') } },
      ]),
      record('user', `the key is ${AWS_KEY}`),
    ]),
  );
  return path;
}

// A Codex rollout under the user's home, in the shape that host writes.
function codexRollout(sessionId: string, cwd: string, prompt: string): string {
  const line = (type: string, payload: object): object => ({
    timestamp: '2026-01-05T10:00:00.000Z',
    type,
    payload,
  });
  const dir = join(userHome, '.codex', 'sessions', '2026', '01', '05');
  mkdirSync(dir, { recursive: true });
  const path = join(dir, `rollout-2026-01-05T10-00-00-${sessionId}.jsonl`);
  writeAged(
    path,
    jsonl([
      line('session_meta', { id: sessionId, cwd }),
      line('response_item', {
        type: 'message',
        role: 'user',
        content: [{ type: 'input_text', text: prompt }],
      }),
    ]),
  );
  return path;
}

interface Spawned {
  file: string;
  args: readonly string[];
  cwd: string | undefined;
}

// A spawn that starts nothing: it records the call, then reports either a
// started child that exits with `exitCode`, or a failure to start.
function fakeSpawn(outcome: { exitCode?: number; error?: NodeJS.ErrnoException } = {}) {
  const calls: Spawned[] = [];
  const spawn: HandoffSpawn = (file, args, options) => {
    calls.push({ file, args, cwd: options.cwd });
    const child = new EventEmitter();
    queueMicrotask(() => {
      if (outcome.error !== undefined) {
        child.emit('error', outcome.error);
        return;
      }
      child.emit('spawn');
      child.emit('exit', outcome.exitCode ?? 0);
    });
    return child;
  };
  return { spawn, calls };
}

// A spawn whose child stays alive until the test ends it.
function liveSpawn() {
  const child = new EventEmitter();
  const spawn: HandoffSpawn = () => child;
  return {
    spawn,
    start: (): boolean => child.emit('spawn'),
    exit: (code: number): boolean => child.emit('exit', code),
  };
}

function deps(over: Partial<HandoffDeps> = {}): HandoffDeps {
  return { userHome, cwd: repo, bareCommand: { platform: 'linux' }, ...over };
}

function handoffEvents(): HandoffAttributes[] {
  const store = join(dataDir(base), 'aka.db');
  if (!existsSync(store)) return [];
  const raw = new DatabaseSync(store);
  const rows = raw
    .prepare("SELECT attributes FROM audit_events WHERE event_type = 'handoff'")
    .all() as { attributes: string }[];
  raw.close();
  return rows.map((row) => HandoffAttributes.parse(JSON.parse(row.attributes)));
}

// Rejected input starts nothing, writes no handoff file and records nothing.
function expectNothingLeftBehind(calls: readonly Spawned[]): void {
  expect(calls).toEqual([]);
  expect(existsSync(join(dataDir(base), 'handoff'))).toBe(false);
  expect(handoffEvents()).toEqual([]);
}

const handoffFile = (source: string, sessionId: string): string =>
  join(dataDir(base), 'handoff', `${source}-${sessionId}.md`);

beforeEach(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), 'aka-handoff-cli-')));
  base = join(root, 'aka');
  userHome = join(root, 'home');
  repo = join(root, 'repo');
  mkdirSync(userHome);
  mkdirSync(repo);
  execFileSync('git', ['init', '-q', repo]);
  writeFileSync(join(repo, 'a.ts'), 'export const a = 1;\n');
  stdout = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
  stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
  process.exitCode = undefined;
});

afterEach(() => {
  vi.restoreAllMocks();
  process.exitCode = undefined;
  removeTree(root);
});

describe('aka handoff', () => {
  it('writes the handoff file for the session in this repository', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry to the payment client');
    const { spawn } = fakeSpawn();

    await runHandoff(['codex', '--home', base], deps({ spawn }));

    const text = readFileSync(handoffFile(SOURCE_TOOL.ClaudeCode, CLAUDE_SESSION), 'utf8');
    expect(text).toContain('# Handoff from Claude Code');
    expect(text).toContain('Add retry to the payment client');
    expect(text).toContain('Working on it.');
    expect(text).toContain(`- ${join(repo, 'a.ts')}`);
    expect(text).toContain('?? a.ts');
    expect(text).toContain('## Before you continue');
  });

  it('masks a secret the session held before the file is written', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const { spawn } = fakeSpawn();

    await runHandoff(['codex', '--home', base], deps({ spawn }));

    const text = readFileSync(handoffFile(SOURCE_TOOL.ClaudeCode, CLAUDE_SESSION), 'utf8');
    expect(text).not.toContain(AWS_KEY);
    expect(out() + err()).not.toContain(AWS_KEY);
  });

  it.skipIf(process.platform === 'win32')(
    'writes the file readable by its owner only',
    async () => {
      claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');

      await runHandoff(['codex', '--print', '--home', base], deps());

      const mode = statSync(handoffFile(SOURCE_TOOL.ClaudeCode, CLAUDE_SESSION)).mode & 0o777;
      expect(mode).toBe(0o600);
    },
  );

  it.each([
    ['claude', 'claude', []],
    ['codex', 'codex', []],
    ['cursor', 'agent', []],
    ['copilot', 'copilot', ['-i']],
    ['antigravity', 'agy', ['-i']],
  ] as const)('starts %s in the repository, pointed at the file', async (name, command, flags) => {
    // A session of each source agent, so every target has another agent to take over from.
    claudeTranscript(CLAUDE_SESSION, repo, 'from claude');
    const source = name === 'claude' ? SOURCE_TOOL.Codex : SOURCE_TOOL.ClaudeCode;
    const sessionId = name === 'claude' ? CODEX_SESSION : CLAUDE_SESSION;
    if (name === 'claude') codexRollout(CODEX_SESSION, repo, 'from codex');
    const { spawn, calls } = fakeSpawn();

    await runHandoff([name, '--home', base], deps({ spawn }));

    expect(calls).toEqual([
      {
        file: command,
        args: [...flags, handoffPrompt(handoffFile(source, sessionId))],
        cwd: repo,
      },
    ]);
  });

  it('hands off the most recent session of this repository, not a newer one elsewhere', async () => {
    claudeTranscript('aaaaaaaa-0000-4000-8000-000000000001', repo, 'older ask');
    claudeTranscript(CLAUDE_SESSION, join(repo, 'packages'), 'newer ask');
    claudeTranscript('aaaaaaaa-0000-4000-8000-000000000002', join(root, 'elsewhere'), 'other repo');
    const { spawn } = fakeSpawn();

    await runHandoff(['codex', '--home', base], deps({ spawn }));

    expect(existsSync(handoffFile(SOURCE_TOOL.ClaudeCode, CLAUDE_SESSION))).toBe(true);
    expect(handoffEvents().map((e) => e.session_id)).toEqual([CLAUDE_SESSION]);
  });

  it('does not hand a session to the agent it came from', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'from claude');
    codexRollout(CODEX_SESSION, repo, 'from codex');
    const { spawn } = fakeSpawn();

    await runHandoff(['codex', '--home', base], deps({ spawn }));

    expect(handoffEvents().map((e) => e.source_tool)).toEqual([SOURCE_TOOL.ClaudeCode]);
  });

  it('hands off the session --session names', async () => {
    const older = 'aaaaaaaa-0000-4000-8000-000000000001';
    claudeTranscript(older, repo, 'older ask');
    claudeTranscript(CLAUDE_SESSION, repo, 'newer ask');
    const { spawn } = fakeSpawn();

    await runHandoff(['codex', '--session', older, '--home', base], deps({ spawn }));

    expect(readFileSync(handoffFile(SOURCE_TOOL.ClaudeCode, older), 'utf8')).toContain('older ask');
  });

  it('refuses an empty --session rather than taking the newest session', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const { spawn, calls } = fakeSpawn();

    for (const blank of ['', '   ']) {
      await runHandoff(['codex', '--session', blank, '--home', base], deps({ spawn }));
      expect(process.exitCode).toBe(1);
    }

    expect(err()).toContain('aka handoff: --session needs a session id');
    expectNothingLeftBehind(calls);
  });

  it.each(['0b6f2c1e', '4222', '0b6f2c1e-1111-4222-8333-44445555666'])(
    'does not take the partial id %s for a session',
    async (partial) => {
      claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
      const { spawn, calls } = fakeSpawn();

      await runHandoff(['codex', '--session', partial, '--home', base], deps({ spawn }));

      expect(process.exitCode).toBe(1);
      expect(err()).toBe(`aka handoff: no Claude Code or Codex session has the id ${partial}\n`);
      expectNothingLeftBehind(calls);
    },
  );

  it('finds a Codex session by the id its rollout records', async () => {
    codexRollout(CODEX_SESSION, repo, 'from codex');

    await runHandoff(['claude', '--session', CODEX_SESSION, '--print', '--home', base], deps());

    expect(existsSync(handoffFile(SOURCE_TOOL.Codex, CODEX_SESSION))).toBe(true);
  });

  it('finds a session by the whole name of its file when its records carry another id', async () => {
    const recorded = 'cccccccc-0000-4000-8000-000000000003';
    const dirOf = join(userHome, '.claude', 'projects', '-work');
    renameSync(
      claudeTranscript(recorded, repo, 'resumed ask'),
      join(dirOf, `${CLAUDE_SESSION}.jsonl`),
    );

    await runHandoff(['codex', '--session', CLAUDE_SESSION, '--print', '--home', base], deps());

    expect(handoffEvents().map((e) => e.session_id)).toEqual([recorded]);
  });

  it('refuses a named session that was working in another repository', async () => {
    const elsewhere = join(root, 'elsewhere');
    claudeTranscript(CLAUDE_SESSION, elsewhere, 'other repo');
    const { spawn, calls } = fakeSpawn();

    await runHandoff(['codex', '--session', CLAUDE_SESSION, '--home', base], deps({ spawn }));

    expect(process.exitCode).toBe(1);
    expect(err()).toBe(
      `aka handoff: session ${CLAUDE_SESSION} was working in ${elsewhere}, not in ${repo}\n`,
    );
    expectNothingLeftBehind(calls);
  });

  it('finds this repository behind any number of newer sessions elsewhere', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const elsewhere = join(root, 'elsewhere');
    for (let i = 0; i < 520; i += 1) {
      claudeTranscript(`bbbbbbbb-0000-4000-8000-${String(i).padStart(12, '0')}`, elsewhere, 'x');
    }

    await runHandoff(['codex', '--print', '--home', base], deps());

    expect(handoffEvents().map((e) => e.session_id)).toEqual([CLAUDE_SESSION]);
  });

  it('with --print outputs the prompt and the file path and starts nothing', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const { spawn, calls } = fakeSpawn();

    await runHandoff(['cursor', '--print', '--home', base], deps({ spawn }));

    const file = handoffFile(SOURCE_TOOL.ClaudeCode, CLAUDE_SESSION);
    expect(calls).toEqual([]);
    expect(out()).toContain(file);
    expect(out()).toContain(handoffPrompt(file));
    expect(handoffEvents()).toEqual([
      {
        source_tool: SOURCE_TOOL.ClaudeCode,
        target_tool: SOURCE_TOOL.Cursor,
        session_id: CLAUDE_SESSION,
        masked_count: 1,
        launched: false,
      },
    ]);
  });

  it('records the handoff while the agent is still running', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const live = liveSpawn();

    const running = runHandoff(['codex', '--home', base], deps({ spawn: live.spawn }));
    expect(handoffEvents()).toEqual([]);
    live.start();

    expect(handoffEvents().map((e) => e.launched)).toEqual([true]);
    live.exit(0);
    await running;
    expect(handoffEvents().map((e) => e.launched)).toEqual([true]);
  });

  it('records the handoff once the agent has started', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const { spawn } = fakeSpawn();

    await runHandoff(['codex', '--home', base], deps({ spawn }));

    expect(handoffEvents()).toEqual([
      {
        source_tool: SOURCE_TOOL.ClaudeCode,
        target_tool: SOURCE_TOOL.Codex,
        session_id: CLAUDE_SESSION,
        masked_count: 1,
        launched: true,
      },
    ]);
  });

  it('hangs the record off the session when the store already holds it', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const db = openLocalDatabase(dataDir(base));
    db.auditEvents.ensureSessionRoot(CLAUDE_SESSION, '2026-01-05T10:00:00.000Z');
    db.close();

    await runHandoff(['codex', '--print', '--home', base], deps());

    const raw = new DatabaseSync(join(dataDir(base), 'aka.db'));
    const row = raw
      .prepare("SELECT root_session_id AS root FROM audit_events WHERE event_type = 'handoff'")
      .get() as { root: string | null };
    raw.close();
    expect(row.root).toBe(CLAUDE_SESSION);
  });

  it('exits with the status the agent exited with', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const { spawn } = fakeSpawn({ exitCode: 3 });

    await runHandoff(['codex', '--home', base], deps({ spawn }));

    expect(process.exitCode).toBe(3);
  });

  it('mentions Codex /import when a Claude Code session goes to Codex', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const { spawn } = fakeSpawn();

    await runHandoff(['codex', '--home', base], deps({ spawn }));

    expect(out()).toContain('/import');
  });

  it('does not mention /import for another target', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const { spawn } = fakeSpawn();

    await runHandoff(['copilot', '--home', base], deps({ spawn }));

    expect(out()).not.toContain('/import');
  });

  it('says how to continue by hand when the agent is not installed', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const missing: NodeJS.ErrnoException = Object.assign(new Error('spawn codex ENOENT'), {
      code: 'ENOENT',
    });
    const { spawn } = fakeSpawn({ error: missing });

    await runHandoff(['codex', '--home', base], deps({ spawn }));

    const file = handoffFile(SOURCE_TOOL.ClaudeCode, CLAUDE_SESSION);
    expect(process.exitCode).toBe(1);
    expect(err()).toContain('codex');
    expect(out()).toContain(handoffPrompt(file));
    expect(handoffEvents().map((e) => e.launched)).toEqual([false]);
  });

  it('fails without writing anything when no session belongs to this repository', async () => {
    claudeTranscript(CLAUDE_SESSION, join(root, 'elsewhere'), 'other repo');
    const { spawn, calls } = fakeSpawn();

    await runHandoff(['codex', '--home', base], deps({ spawn }));

    expect(process.exitCode).toBe(1);
    expect(err()).toMatch(/no .*session/i);
    expect(calls).toEqual([]);
    expect(existsSync(join(dataDir(base), 'handoff'))).toBe(false);
    expect(handoffEvents()).toEqual([]);
  });

  it('refuses an agent it cannot hand off to', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const { spawn, calls } = fakeSpawn();

    await runHandoff(['chatgpt', '--home', base], deps({ spawn }));

    expect(process.exitCode).toBe(1);
    expect(err()).toContain('Usage: aka handoff');
    expectNothingLeftBehind(calls);
  });

  it.each([
    [['codex', '--nope'], "Unknown option '--nope'"],
    [['codex', '--session'], "Option '--session' argument is ambiguous"],
  ])('refuses %j, naming what is wrong', async (argv, reason) => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const { spawn, calls } = fakeSpawn();

    await runHandoff([...argv, '--home', base], deps({ spawn }));

    expect(process.exitCode).toBe(1);
    expect(err()).toContain(reason);
    expect(err()).toContain('Usage: aka handoff');
    expectNothingLeftBehind(calls);
  });

  it.each([[[]], [['codex', 'cursor']], [['agent']], [['agy']]])(
    'refuses the positionals %j',
    async (argv) => {
      claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
      const { spawn, calls } = fakeSpawn();

      await runHandoff([...argv, '--home', base], deps({ spawn }));

      expect(process.exitCode).toBe(1);
      expect(err()).toMatch(
        /^Usage: aka handoff <claude \| codex \| cursor \| copilot \| antigravity>/,
      );
      expectNothingLeftBehind(calls);
    },
  );

  it('says how to continue by hand when the agent cannot be started safely', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const { spawn, calls } = fakeSpawn();
    const windows = { platform: 'win32' as const, home: userHome, resolve: () => undefined };

    await runHandoff(['codex', '--home', base], deps({ spawn, bareCommand: windows }));

    const file = handoffFile(SOURCE_TOOL.ClaudeCode, CLAUDE_SESSION);
    expect(process.exitCode).toBe(1);
    expect(calls).toEqual([]);
    expect(err()).toContain('aka handoff: could not start codex: ');
    expect(out()).toContain(handoffPrompt(file));
    expect(handoffEvents().map((e) => e.launched)).toEqual([false]);
  });

  it('treats a spawn that throws as an agent that did not start', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    const spawn: HandoffSpawn = () => {
      throw new Error('spawn EACCES');
    };

    await runHandoff(['codex', '--home', base], deps({ spawn }));

    expect(process.exitCode).toBe(1);
    expect(err()).toBe(
      'aka handoff: could not start codex; is Codex installed and on your PATH?\n',
    );
    expect(handoffEvents().map((e) => e.launched)).toEqual([false]);
  });

  it('still hands off when the record cannot be written', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    // A directory where the store file belongs, so the store cannot be opened.
    mkdirSync(join(dataDir(base), 'aka.db'), { recursive: true });
    const { spawn, calls } = fakeSpawn({ exitCode: 0 });

    await runHandoff(['codex', '--home', base], deps({ spawn }));

    expect(calls).toHaveLength(1);
    expect(process.exitCode).toBe(0);
    expect(err()).toContain('aka handoff: could not record the handoff: ');
    expect(existsSync(handoffFile(SOURCE_TOOL.ClaudeCode, CLAUDE_SESSION))).toBe(true);
  });
  it('prints a session id and directory from a transcript without control characters', async () => {
    const elsewhere = `${join(root, 'else')}\u001b[2J\nwhere`;
    // The id the records carry holds an escape; the file keeps a plain name.
    const path = claudeTranscript(CLAUDE_SESSION, elsewhere, 'other repo');
    writeFileSync(
      path,
      readFileSync(path, 'utf8').replaceAll(CLAUDE_SESSION, `${CLAUDE_SESSION}\\u001b[31m`),
    );

    await runHandoff(['codex', '--session', CLAUDE_SESSION, '--home', base], deps());

    expect(process.exitCode).toBe(1);
    expect(err()).toBe(
      `aka handoff: session ${CLAUDE_SESSION} was working in ${join(root, 'else')}[2Jwhere, not in ${repo}\n`,
    );
  });

  it('says so and starts nothing when the handoff file cannot be written', async () => {
    claudeTranscript(CLAUDE_SESSION, repo, 'Add retry');
    // A file where the handoff directory belongs.
    mkdirSync(dataDir(base), { recursive: true });
    writeFileSync(join(dataDir(base), 'handoff'), '');
    const { spawn, calls } = fakeSpawn();

    await runHandoff(['codex', '--home', base], deps({ spawn }));

    expect(process.exitCode).toBe(1);
    expect(err()).toContain('aka handoff: could not write the handoff file: ');
    expect(calls).toEqual([]);
    expect(handoffEvents()).toEqual([]);
  });
});
