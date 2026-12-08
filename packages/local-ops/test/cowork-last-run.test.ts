import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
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
    expect(readCoworkLastRun(dir)?.status).toBe('imported');
  });

  it('is null when there is no marker, or it does not parse as a run', () => {
    expect(readCoworkLastRun(dir)).toBeNull();
    writeFileSync(join(dir, COWORK_LAST_RUN_FILE), '{not json');
    expect(readCoworkLastRun(dir)).toBeNull();
    writeFileSync(join(dir, COWORK_LAST_RUN_FILE), JSON.stringify({ status: 'odd' }));
    expect(readCoworkLastRun(dir)).toBeNull();
  });

  it('writes nothing, and does not throw, when the data directory is missing', () => {
    const missing = join(dir, 'nope');
    expect(() => {
      writeCoworkLastRun(missing, { status: 'skipped', at: AT.toISOString(), reason: 'error' });
    }).not.toThrow();
    expect(readCoworkLastRun(missing)).toBeNull();
  });
});
