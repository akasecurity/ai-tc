import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { ATTACHED_DERIVED_FILENAMES, clearAttachmentDerivedState } from '@akasecurity/persistence';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  HOOK_FAIL_OPENS_FILENAME,
  hookFailOpensPath,
  parseHookFailOpenReason,
  readHookFailOpens,
  recordHookFailOpen,
} from '../src/hook-fail-opens.ts';

describe('parseHookFailOpenReason', () => {
  it('gives back a name on the list', () => {
    expect(parseHookFailOpenReason('stop-threw')).toBe('stop-threw');
    expect(parseHookFailOpenReason('input-unscanned')).toBe('input-unscanned');
  });

  it.each([undefined, '', 'Stop-threw', 'stop-threw ', 'constructor', '__proto__', '0', 3, null])(
    'gives nothing for %j',
    (value) => {
      expect(parseHookFailOpenReason(value)).toBeUndefined();
    },
  );
});

// Failing open is the ABSENCE of output, so a hook that throws leaves no trace
// the host, the store or the control plane can see. This file is the one
// trace, and everything about it is shaped by being written from inside a
// catch: it must never throw, never print, and never carry the error it counts.
describe('recordHookFailOpen / readHookFailOpens', () => {
  let root: string;
  let dataDir: string;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'aka-fail-opens-'));
    dataDir = join(root, 'data');
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('reads null before anything was recorded', () => {
    expect(readHookFailOpens(dataDir)).toBeNull();
  });

  it('counts one exit per call and keeps the latest clock', () => {
    recordHookFailOpen(dataDir, 1_000);
    recordHookFailOpen(dataDir, 2_000);
    expect(readHookFailOpens(dataDir)).toEqual({ failOpens: 2, lastAtMs: 2_000 });
  });

  it('keeps a count per reason, and counts an exit given none in the total only', () => {
    recordHookFailOpen(dataDir, 1_000, 'pre-tool-use-threw');
    recordHookFailOpen(dataDir, 2_000, 'response-unscanned');
    recordHookFailOpen(dataDir, 3_000);
    recordHookFailOpen(dataDir, 4_000, 'pre-tool-use-threw');
    expect(readHookFailOpens(dataDir)).toEqual({
      failOpens: 4,
      lastAtMs: 4_000,
      reasons: { 'pre-tool-use-threw': 2, 'response-unscanned': 1 },
    });
  });

  it('adds reasons to a tally written without them', () => {
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(hookFailOpensPath(dataDir), JSON.stringify({ failOpens: 7, lastAtMs: 1 }));
    recordHookFailOpen(dataDir, 2_000, 'account-check');
    expect(readHookFailOpens(dataDir)).toEqual({
      failOpens: 8,
      lastAtMs: 2_000,
      reasons: { 'account-check': 1 },
    });
  });

  it('reads back only known reasons with a usable count, and keeps the total', () => {
    // The names are rendered in a terminal, so one this build does not know is
    // dropped rather than passed through.
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(
      hookFailOpensPath(dataDir),
      '{"failOpens":9,"lastAtMs":5,"reasons":{"stop-threw":2,"/Users/x/secret":3,' +
        '"account-check":1.5,"response-unscanned":-1,"server-timeout":"4","__proto__":{"a":1}}}',
    );
    expect(readHookFailOpens(dataDir)).toEqual({
      failOpens: 9,
      lastAtMs: 5,
      reasons: { 'stop-threw': 2 },
    });
    writeFileSync(hookFailOpensPath(dataDir), '{"failOpens":9,"lastAtMs":5,"reasons":null}');
    expect(readHookFailOpens(dataDir)).toEqual({ failOpens: 9, lastAtMs: 5 });
    writeFileSync(hookFailOpensPath(dataDir), '{"failOpens":9,"lastAtMs":5,"reasons":[3]}');
    expect(readHookFailOpens(dataDir)).toEqual({ failOpens: 9, lastAtMs: 5 });
  });

  it('creates the data dir and writes the tally owner-only, newline-terminated', () => {
    recordHookFailOpen(dataDir, 1_000);
    // A positive conditional rather than a skip: the newline check below is
    // real on every platform. Windows derives st_mode from a single read-only
    // attribute, so only the mode half is scoped.
    if (process.platform !== 'win32') {
      expect(statSync(hookFailOpensPath(dataDir)).mode & 0o777).toBe(0o600);
    }
    expect(readFileSync(hookFailOpensPath(dataDir), 'utf8')).toMatch(/\}\n$/);
  });

  it.each<[string, string]>([
    ['not json', '{not json'],
    ['a non-object', '[]'],
    ['a zero count', JSON.stringify({ failOpens: 0, lastAtMs: 1 })],
    ['a negative count', JSON.stringify({ failOpens: -3, lastAtMs: 1 })],
    ['a non-numeric count', JSON.stringify({ failOpens: 'many', lastAtMs: 1 })],
    ['a non-finite count', '{"failOpens":1e999,"lastAtMs":1}'],
    ['a non-numeric clock', JSON.stringify({ failOpens: 3, lastAtMs: 'yesterday' })],
    ['a fractional count', JSON.stringify({ failOpens: 1.5, lastAtMs: 1 })],
    ['a count past the safe-integer range', '{"failOpens":9007199254740992,"lastAtMs":1}'],
    ['a zero clock', JSON.stringify({ failOpens: 3, lastAtMs: 0 })],
    ['a negative clock', JSON.stringify({ failOpens: 3, lastAtMs: -1000 })],
    ['a fractional clock', JSON.stringify({ failOpens: 3, lastAtMs: 1.5 })],
    ['a clock past the safe-integer range', '{"failOpens":3,"lastAtMs":1e300}'],
  ])('reads %s as nothing recorded', (_label, body) => {
    // Validated rather than trusted: the values are rendered, so a hand-edited
    // or truncated file must produce silence, never an arbitrary line.
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(hookFailOpensPath(dataDir), body);
    expect(readHookFailOpens(dataDir)).toBeNull();
  });

  it('a corrupt tally restarts from one rather than refusing to count', () => {
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(hookFailOpensPath(dataDir), '{not json');
    recordHookFailOpen(dataDir, 5_000);
    expect(readHookFailOpens(dataDir)).toEqual({ failOpens: 1, lastAtMs: 5_000 });
  });

  it('saturates at the largest count it can read back instead of restarting from one', () => {
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(
      hookFailOpensPath(dataDir),
      JSON.stringify({ failOpens: Number.MAX_SAFE_INTEGER, lastAtMs: 1 }),
    );
    recordHookFailOpen(dataDir, 2_000);
    expect(readHookFailOpens(dataDir)).toEqual({
      failOpens: Number.MAX_SAFE_INTEGER,
      lastAtMs: 2_000,
    });
  });

  it('saturates a reason at the largest count it can read back', () => {
    mkdirSync(dataDir, { recursive: true });
    const most = Number.MAX_SAFE_INTEGER;
    writeFileSync(
      hookFailOpensPath(dataDir),
      JSON.stringify({ failOpens: most, lastAtMs: 1, reasons: { 'stop-threw': most } }),
    );
    recordHookFailOpen(dataDir, 2_000, 'stop-threw');
    expect(readHookFailOpens(dataDir)?.reasons).toEqual({ 'stop-threw': most });
  });

  it('is not attachment state: a detach clears the derived files and leaves the tally', () => {
    // Both detach surfaces clear the attachment's derived files through
    // clearAttachmentDerivedState. A hook failing open is the same fault on an
    // attached machine and a standalone one, so its count must survive that.
    expect(ATTACHED_DERIVED_FILENAMES).not.toContain(HOOK_FAIL_OPENS_FILENAME);
    recordHookFailOpen(dataDir, 1_000);
    const [firstDerived] = ATTACHED_DERIVED_FILENAMES;
    if (firstDerived === undefined) throw new Error('the derived-file list is empty');
    writeFileSync(join(dataDir, firstDerived), '{}\n');
    clearAttachmentDerivedState(dataDir);
    // The positive control: the clear really ran against this directory.
    expect(existsSync(join(dataDir, firstDerived))).toBe(false);
    expect(readHookFailOpens(dataDir)).toEqual({ failOpens: 1, lastAtMs: 1_000 });
  });

  it('never throws where nothing under the data dir can be written', () => {
    // A FILE in the path blocks mkdir with ENOTDIR regardless of ownership or
    // mode — the reliable fault, since a chmod'd directory is silently
    // re-widened by the owner-only mkdir.
    const blocker = join(root, 'not-a-dir');
    writeFileSync(blocker, '');
    const unwritable = join(blocker, 'data');
    expect(() => {
      recordHookFailOpen(unwritable, 1);
    }).not.toThrow();
    expect(readHookFailOpens(unwritable)).toBeNull();
  });
});
