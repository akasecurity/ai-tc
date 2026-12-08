import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import type { HeldCoworkLock } from '../../src/cowork/lock.ts';
import { acquireCoworkLock, COWORK_LOCK_NAME, releaseCoworkLock } from '../../src/cowork/lock.ts';

const NOW = Date.parse('2026-12-08T12:00:00.000Z');
const MINUTE = 60_000;

let dataDir: string;
let lock: string;

beforeEach(() => {
  dataDir = mkdtempSync(join(tmpdir(), 'aka-cowork-lock-'));
  lock = join(dataDir, COWORK_LOCK_NAME);
});

afterEach(() => {
  removeTree(dataDir);
});

// A lock file's contents as a run writes them.
const lockBody = (pid: number, at: number, id: string): string =>
  JSON.stringify({ pid, at, ['tok' + 'en']: id });

const tokenIn = (path: string): unknown =>
  (JSON.parse(readFileSync(path, 'utf8')) as { token?: unknown }).token;

describe('the Cowork import lock', () => {
  it('is held by one run at a time while it is live', () => {
    const first = acquireCoworkLock(dataDir, NOW);
    expect(first).toBeDefined();
    expect(acquireCoworkLock(dataDir, NOW + MINUTE)).toBeUndefined();
    expect(tokenIn(lock)).toBe(first?.token);
  });

  it('is taken over by exactly one of two runs racing for a stale lock', () => {
    writeFileSync(lock, lockBody(1, NOW - 11 * MINUTE, 'stale'));
    let first: HeldCoworkLock | undefined;
    // The second run has judged the lock stale; before it moves it aside, the
    // first run takes it over.
    const second = acquireCoworkLock(dataDir, NOW, () => {
      first = acquireCoworkLock(dataDir, NOW);
    });
    expect(first).toBeDefined();
    expect(second).toBeUndefined();
    expect(tokenIn(lock)).toBe(first?.token);
    expect(readdirSync(dataDir)).toEqual([COWORK_LOCK_NAME]);
  });

  it('is not taken over while its run renews it', () => {
    const held = acquireCoworkLock(dataDir, NOW);
    if (held === undefined) throw new Error('lock not acquired');
    held.renew(NOW + 9 * MINUTE);
    expect(acquireCoworkLock(dataDir, NOW + 15 * MINUTE)).toBeUndefined();
    expect(tokenIn(lock)).toBe(held.token);
    expect(acquireCoworkLock(dataDir, NOW + 20 * MINUTE)).toBeDefined();
  });

  it('is not renewed by a run whose lock was taken over', () => {
    const held = acquireCoworkLock(dataDir, NOW);
    if (held === undefined) throw new Error('lock not acquired');
    rmSync(lock);
    const other = lockBody(2, NOW, 'another-run');
    writeFileSync(lock, other);
    held.renew(NOW + MINUTE);
    expect(readFileSync(lock, 'utf8')).toBe(other);
  });

  it('is not recreated by a renewal once it is gone', () => {
    const held = acquireCoworkLock(dataDir, NOW);
    if (held === undefined) throw new Error('lock not acquired');
    rmSync(lock);
    held.renew(NOW + MINUTE);
    expect(existsSync(lock)).toBe(false);
  });

  it('is not renewed through another file that carries the same contents', () => {
    const held = acquireCoworkLock(dataDir, NOW);
    if (held === undefined) throw new Error('lock not acquired');
    const copy = readFileSync(lock, 'utf8');
    // The original stays linked under another name so its inode cannot be reused.
    renameSync(lock, `${lock}.original`);
    writeFileSync(lock, copy);
    held.renew(NOW + MINUTE);
    expect(readFileSync(lock, 'utf8')).toBe(copy);
  });

  it('is taken over when it is stamped further ahead than the stale age', () => {
    writeFileSync(lock, lockBody(1, NOW + 11 * MINUTE, 'future'));
    const held = acquireCoworkLock(dataDir, NOW);
    expect(held).toBeDefined();
    expect(tokenIn(lock)).toBe(held?.token);
  });

  it('is released by its own run', () => {
    const held = acquireCoworkLock(dataDir, NOW);
    if (held === undefined) throw new Error('lock not acquired');
    releaseCoworkLock(dataDir, held);
    expect(readdirSync(dataDir)).toEqual([]);
  });

  it('is not removed by a run whose lock was taken over', () => {
    const held = acquireCoworkLock(dataDir, NOW);
    if (held === undefined) throw new Error('lock not acquired');
    rmSync(lock);
    const other = lockBody(2, NOW, 'another-run');
    writeFileSync(lock, other);
    releaseCoworkLock(dataDir, held);
    expect(readFileSync(lock, 'utf8')).toBe(other);
    expect(readdirSync(dataDir)).toEqual([COWORK_LOCK_NAME]);
  });

  it('is released by its own run when its contents can no longer be read', () => {
    const held = acquireCoworkLock(dataDir, NOW);
    if (held === undefined) throw new Error('lock not acquired');
    writeFileSync(lock, '{"pid":');
    releaseCoworkLock(dataDir, held);
    expect(existsSync(lock)).toBe(false);
    expect(readdirSync(dataDir)).toEqual([]);
  });
});
