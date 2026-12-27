import { chmodSync, mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import {
  COWORK_LAST_RUN_FILE,
  coworkLastRunOf,
  readCoworkLastRun,
  writeCoworkLastRun,
} from '../src/cowork-last-run.ts';

const AT = new Date('2026-12-08T10:00:00.000Z');
let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'aka-cowork-last-run-'));
});
afterEach(() => {
  removeTree(dir);
});

describe('coworkLastRunOf', () => {
  it('keeps the counts of an imported run and the reason of a skipped one', () => {
    const imported = {
      status: 'imported' as const,
      sessions: 3,
      toolCalls: 9,
      findings: 1,
      skipped: 2,
      unchanged: 4,
    };
    expect(coworkLastRunOf(imported, AT)).toEqual({
      status: 'imported',
      at: AT.toISOString(),
      sessions: 3,
      findings: 1,
    });
    expect(coworkLastRunOf({ status: 'skipped', reason: 'throttled' }, AT)).toEqual({
      status: 'skipped',
      at: AT.toISOString(),
      reason: 'throttled',
    });
    expect(
      coworkLastRunOf({ status: 'skipped', reason: 'disabled', jobRemovalFailed: true }, AT),
    ).toEqual({
      status: 'skipped',
      at: AT.toISOString(),
      reason: 'disabled',
      jobRemovalFailed: true,
    });
  });
});

describe('the last-run marker', () => {
  it('reads back what was written, owner-only, under the data directory', () => {
    writeCoworkLastRun(dir, { status: 'skipped', at: AT.toISOString(), reason: 'error' });
    expect(readCoworkLastRun(dir)).toEqual({
      status: 'skipped',
      at: AT.toISOString(),
      reason: 'error',
    });
    const path = join(dir, COWORK_LAST_RUN_FILE);
    expect(JSON.parse(readFileSync(path, 'utf8'))).toMatchObject({ reason: 'error' });
    if (process.platform !== 'win32') expect(statSync(path).mode & 0o077).toBe(0);
  });

  it('replaces the previous run', () => {
    writeCoworkLastRun(dir, { status: 'skipped', at: AT.toISOString(), reason: 'locked' });
    writeCoworkLastRun(dir, { status: 'imported', at: AT.toISOString(), sessions: 1, findings: 0 });
    expect(readCoworkLastRun(dir)).toMatchObject({ status: 'imported' });
  });

  it('is null when there is no marker', () => {
    expect(readCoworkLastRun(dir)).toBeNull();
    expect(readCoworkLastRun(join(dir, 'nope'))).toBeNull();
  });

  it.each(['{not json', JSON.stringify({ status: 'odd' }), ''])(
    'reads a marker that does not parse as a run (%j) as unreadable, not absent',
    (content) => {
      writeFileSync(join(dir, COWORK_LAST_RUN_FILE), content);
      expect(readCoworkLastRun(dir)).toBe('unreadable');
    },
  );

  it('reads a marker that exists but cannot be read as unreadable', () => {
    mkdirSync(join(dir, COWORK_LAST_RUN_FILE));
    expect(readCoworkLastRun(dir)).toBe('unreadable');
  });

  it('creates a missing data directory, owner-only, to record the run', () => {
    const missing = join(dir, 'home', 'data');
    writeCoworkLastRun(missing, { status: 'skipped', at: AT.toISOString(), reason: 'error' });
    expect(readCoworkLastRun(missing)).toEqual({
      status: 'skipped',
      at: AT.toISOString(),
      reason: 'error',
    });
    if (process.platform !== 'win32') expect(statSync(missing).mode & 0o077).toBe(0);
  });

  it('tightens an existing data directory that drifted to a wider mode', (ctx) => {
    if (process.platform === 'win32') ctx.skip('Windows has no POSIX directory modes');
    const data = join(dir, 'data');
    mkdirSync(data);
    chmodSync(data, 0o755);
    writeCoworkLastRun(data, { status: 'skipped', at: AT.toISOString(), reason: 'error' });
    expect(statSync(data).mode & 0o077).toBe(0);
  });

  it('does not throw when the data directory cannot be created', () => {
    const blocker = join(dir, 'blocker');
    writeFileSync(blocker, 'x');
    expect(() => {
      writeCoworkLastRun(join(blocker, 'data'), {
        status: 'skipped',
        at: AT.toISOString(),
        reason: 'error',
      });
    }).not.toThrow();
  });
});
