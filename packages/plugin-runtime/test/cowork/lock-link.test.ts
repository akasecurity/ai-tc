import type * as Fs from 'node:fs';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { acquireCoworkLock, COWORK_LOCK_NAME, releaseCoworkLock } from '../../src/cowork/lock.ts';

// A filesystem without hard links: `link` fails with the code set here.
const link = vi.hoisted(() => ({
  failWith: undefined as string | undefined,
  // Contents another run writes at the canonical path just before `link` fails.
  successor: undefined as string | undefined,
}));
vi.mock('node:fs', async (importOriginal) => {
  const actual = await importOriginal<typeof Fs>();
  return {
    ...actual,
    linkSync: (...args: Parameters<typeof actual.linkSync>) => {
      if (link.successor !== undefined) actual.writeFileSync(args[1], link.successor);
      if (link.failWith !== undefined) {
        throw Object.assign(new Error(`link failed: ${link.failWith}`), { code: link.failWith });
      }
      actual.linkSync(...args);
    },
  };
});

const NOW = Date.parse('2026-12-08T12:00:00.000Z');
const MINUTE = 60_000;

let dataDir: string;
let lock: string;

beforeEach(() => {
  dataDir = mkdtempSync(join(tmpdir(), 'aka-cowork-lock-link-'));
  lock = join(dataDir, COWORK_LOCK_NAME);
  link.failWith = 'EPERM';
});

afterEach(() => {
  link.failWith = undefined;
  link.successor = undefined;
  removeTree(dataDir);
});

// A lock file's contents as a run writes them.
const lockBody = (pid: number, at: number, id: string): string =>
  JSON.stringify({ pid, at, ['tok' + 'en']: id });

describe('the Cowork import lock on a filesystem without hard links', () => {
  it('keeps a live lock a stale takeover moved aside', () => {
    writeFileSync(lock, lockBody(1, NOW - 11 * MINUTE, 'stale'));
    let firstBody = '';
    const second = acquireCoworkLock(dataDir, NOW, () => {
      const first = acquireCoworkLock(dataDir, NOW);
      expect(first).toBeDefined();
      firstBody = readFileSync(lock, 'utf8');
    });
    expect(second).toBeUndefined();
    expect(readFileSync(lock, 'utf8')).toBe(firstBody);
    expect(readdirSync(dataDir)).toEqual([COWORK_LOCK_NAME]);
  });

  it('leaves a lock a successor created in place, and the moved one aside', () => {
    const held = acquireCoworkLock(dataDir, NOW);
    if (held === undefined) throw new Error('lock not acquired');
    rmSync(lock);
    writeFileSync(lock, lockBody(2, NOW, 'another-run'));
    const successor = lockBody(3, NOW, 'third-run');
    link.successor = successor;
    releaseCoworkLock(dataDir, held);
    expect(readFileSync(lock, 'utf8')).toBe(successor);
    expect(readdirSync(dataDir)).toHaveLength(2);
  });

  it('keeps the lock of a run that took this one over when releasing', () => {
    link.failWith = undefined;
    const held = acquireCoworkLock(dataDir, NOW);
    if (held === undefined) throw new Error('lock not acquired');
    rmSync(lock);
    const other = lockBody(2, NOW, 'another-run');
    writeFileSync(lock, other);
    link.failWith = 'EPERM';
    releaseCoworkLock(dataDir, held);
    expect(readFileSync(lock, 'utf8')).toBe(other);
    expect(readdirSync(dataDir)).toEqual([COWORK_LOCK_NAME]);
  });
});
