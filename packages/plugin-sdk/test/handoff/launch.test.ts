import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { HandoffTarget, SOURCE_TOOL } from '@akasecurity/schema';
import { afterEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { isBareCommandUnsupported } from '../../src/bare-command.ts';
import { HANDOFF_AGENTS } from '../../src/handoff/agents.ts';
import { HANDOFF_KEPT_FILES, handoffFilePath, writeHandoffFile } from '../../src/handoff/file.ts';
import { handoffPrompt, planHandoffLaunch } from '../../src/handoff/launch.ts';

const FILE = '/home/dev/.aka/data/handoff/claude-code-session-1.md';
const REPO = '/work/payments';
const prompt = handoffPrompt(FILE);

describe('handoffPrompt', () => {
  it('is one line that names the handoff file', () => {
    expect(prompt).toContain(FILE);
    expect(prompt).not.toContain('\n');
  });
});

describe('planHandoffLaunch', () => {
  const posix = { platform: 'linux' as const };

  it.each([
    [SOURCE_TOOL.ClaudeCode, 'claude', [prompt]],
    [SOURCE_TOOL.Codex, 'codex', [prompt]],
    [SOURCE_TOOL.Cursor, 'agent', [prompt]],
    [SOURCE_TOOL.Copilot, 'copilot', ['-i', prompt]],
    [SOURCE_TOOL.Antigravity, 'agy', ['-i', prompt]],
  ] as const)('starts %s in the repository with the prompt', (target, file, args) => {
    const plan = planHandoffLaunch(target, FILE, REPO, posix);
    expect(plan.file).toBe(file);
    expect(plan.args).toEqual(args);
    expect(plan.options).toEqual({ cwd: REPO });
  });

  it.each(HandoffTarget.options)(
    'gives %s its own flags and the one-line prompt, and nothing else',
    (target) => {
      const plan = planHandoffLaunch(target, FILE, REPO, posix);
      expect(plan.args).toEqual(HANDOFF_AGENTS[target].args(handoffPrompt(FILE)));
      expect(plan.args.filter((arg) => arg !== prompt).every((arg) => /^-\w+$/.test(arg))).toBe(
        true,
      );
    },
  );

  const WIN_REPO = 'C:\\work\\payments';
  const WIN_FILE = 'C:\\Users\\dev\\.aka\\data\\handoff\\claude-code-s.md';
  const windows = (resolved: string | undefined) => ({
    platform: 'win32' as const,
    home: 'C:\\Users\\dev',
    resolve: () => resolved,
  });

  it('on Windows runs a real executable by its resolved path, in the repository', () => {
    const exe = 'C:\\Users\\dev\\bin\\codex.exe';
    const plan = planHandoffLaunch(SOURCE_TOOL.Codex, WIN_FILE, WIN_REPO, windows(exe));
    expect(plan.file).toBe(exe);
    expect(plan.args).toEqual([handoffPrompt(WIN_FILE)]);
    expect(plan.options).toEqual({ cwd: WIN_REPO });
  });

  it('on Windows runs a batch shim by its resolved path, so the repository is never searched', () => {
    const shim = 'C:\\Users\\dev\\AppData\\Roaming\\npm\\codex.cmd';
    const plan = planHandoffLaunch(SOURCE_TOOL.Codex, WIN_FILE, WIN_REPO, windows(shim));
    expect(plan.args).toEqual([]);
    expect(plan.options).toEqual({ shell: true, cwd: WIN_REPO });
    expect(plan.file.startsWith(`"${shim}" "`)).toBe(true);
  });

  it('on Windows refuses a command that resolves to nothing rather than search the repository', () => {
    let thrown: unknown;
    try {
      planHandoffLaunch(SOURCE_TOOL.Codex, WIN_FILE, WIN_REPO, windows(undefined));
    } catch (err) {
      thrown = err;
    }
    expect(isBareCommandUnsupported(thrown)).toBe(true);
  });

  it('on Windows refuses a shim whose prompt cannot cross cmd.exe', () => {
    const shim = 'C:\\Users\\dev\\AppData\\Roaming\\npm\\codex.cmd';
    const hazardous = 'C:\\Users\\100%dev\\.aka\\data\\handoff\\s.md';
    let thrown: unknown;
    try {
      planHandoffLaunch(SOURCE_TOOL.Codex, hazardous, WIN_REPO, windows(shim));
    } catch (err) {
      thrown = err;
    }
    expect(isBareCommandUnsupported(thrown)).toBe(true);
  });
});

describe('the handoff file', () => {
  let dir: string | undefined;
  afterEach(() => {
    if (dir !== undefined) removeTree(dir);
    dir = undefined;
  });

  it('lives under the data directory, named for the source agent and session', () => {
    expect(handoffFilePath('/home/dev/.aka/data', SOURCE_TOOL.ClaudeCode, 'session-1')).toBe(
      join('/home/dev/.aka/data', 'handoff', 'claude-code-session-1.md'),
    );
  });

  it('cannot be steered out of its directory by a session id', () => {
    const path = handoffFilePath('/d', SOURCE_TOOL.Codex, '../../etc/passwd');
    expect(path.startsWith(join('/d', 'handoff'))).toBe(true);
    expect(path).not.toContain('..');
  });

  it('keeps two session ids that reduce to the same name in two files', () => {
    const data = '/d';
    const slash = handoffFilePath(data, SOURCE_TOOL.Codex, 'a/b');
    const space = handoffFilePath(data, SOURCE_TOOL.Codex, 'a b');
    expect(slash).not.toBe(space);
    expect(slash).not.toBe(handoffFilePath(data, SOURCE_TOOL.Codex, 'a_b'));
    expect(handoffFilePath(data, SOURCE_TOOL.Codex, 'a_b')).toBe(
      join(data, 'handoff', 'codex-a_b.md'),
    );
  });

  it.skipIf(process.platform === 'win32')('is written readable by its owner only', () => {
    dir = mkdtempSync(join(tmpdir(), 'aka-handoff-'));
    const path = handoffFilePath(dir, SOURCE_TOOL.ClaudeCode, 'session-1');
    writeHandoffFile(path, 'first');
    writeHandoffFile(path, 'second');
    expect(readFileSync(path, 'utf8')).toBe('second');
    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(statSync(join(dir, 'handoff')).mode & 0o777).toBe(0o700);
  });
  it.skipIf(process.platform === 'win32')(
    'refuses a handoff directory that is a symbolic link, leaving its target alone',
    () => {
      dir = mkdtempSync(join(tmpdir(), 'aka-handoff-'));
      const target = join(dir, 'shared');
      mkdirSync(target, { mode: 0o755 });
      symlinkSync(target, join(dir, 'handoff'));

      const path = handoffFilePath(dir, SOURCE_TOOL.ClaudeCode, 'session-1');
      expect(() => {
        writeHandoffFile(path, 'document');
      }).toThrow(/symbolic link/);

      expect(readdirSync(target)).toEqual([]);
      expect(statSync(target).mode & 0o777).toBe(0o755);
    },
  );

  it.skipIf(process.platform === 'win32')(
    'replaces a symbolic link at the file, leaving its target alone',
    () => {
      dir = mkdtempSync(join(tmpdir(), 'aka-handoff-'));
      const target = join(dir, 'profile');
      writeFileSync(target, 'export PATH\n', { mode: 0o644 });
      const path = handoffFilePath(dir, SOURCE_TOOL.ClaudeCode, 'session-1');
      mkdirSync(join(dir, 'handoff'));
      symlinkSync(target, path);

      writeHandoffFile(path, 'document');

      expect(readFileSync(target, 'utf8')).toBe('export PATH\n');
      expect(statSync(target).mode & 0o777).toBe(0o644);
      expect(lstatSync(path).isSymbolicLink()).toBe(false);
      expect(readFileSync(path, 'utf8')).toBe('document');
    },
  );

  it('leaves no partial file beside the document', () => {
    dir = mkdtempSync(join(tmpdir(), 'aka-handoff-'));
    const path = handoffFilePath(dir, SOURCE_TOOL.ClaudeCode, 'session-1');
    writeHandoffFile(path, 'document');
    expect(readdirSync(join(dir, 'handoff'))).toEqual(['claude-code-session-1.md']);
  });

  it('keeps only the newest documents, and always the one just written', () => {
    const data = mkdtempSync(join(tmpdir(), 'aka-handoff-'));
    dir = data;
    const pathOf = (n: number): string =>
      handoffFilePath(data, SOURCE_TOOL.Codex, `session-${String(n).padStart(2, '0')}`);
    for (let n = 0; n < HANDOFF_KEPT_FILES + 5; n += 1) {
      writeHandoffFile(pathOf(n), 'document');
      const at = new Date(Date.parse('2026-01-05T10:00:00.000Z') + n * 1000);
      utimesSync(pathOf(n), at, at);
    }
    // Written last, and stamped older than every other document.
    const stale = handoffFilePath(data, SOURCE_TOOL.Codex, 'stale');
    writeHandoffFile(stale, 'document');

    const kept = readdirSync(join(data, 'handoff')).sort();
    expect(kept).toHaveLength(HANDOFF_KEPT_FILES);
    expect(kept).toContain('codex-stale.md');
    expect(kept).not.toContain('codex-session-05.md');
    expect(kept).toContain('codex-session-06.md');
  });
});
