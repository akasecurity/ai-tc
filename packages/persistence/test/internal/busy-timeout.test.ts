import { DatabaseSync } from 'node:sqlite';

import { describe, expect, it } from 'vitest';

import {
  BUSY_TIMEOUT_MS,
  isBusy,
  setBusyTimeout,
  waitBriefly,
} from '../../src/internal/busy-timeout.ts';

describe('waitBriefly', () => {
  it('shortens the wait enough for a hundred writes to take less than one full wait', () => {
    const db = new DatabaseSync(':memory:');
    setBusyTimeout(db, BUSY_TIMEOUT_MS);
    waitBriefly(db);
    const short = Number(Object.values(db.prepare('PRAGMA busy_timeout').get() ?? {})[0]);
    db.close();
    expect(short).toBeGreaterThan(0);
    // A call that blocks a hundred values makes a hundred writes, one after the other.
    expect(100 * short).toBeLessThan(BUSY_TIMEOUT_MS);
  });
});

describe('isBusy', () => {
  it('knows the code and its refinements, and nothing else', () => {
    expect(isBusy({ errcode: 5 })).toBe(true);
    // SQLITE_BUSY_SNAPSHOT
    expect(isBusy({ errcode: 517 })).toBe(true);
    // SQLITE_READONLY
    expect(isBusy({ errcode: 8 })).toBe(false);
    expect(isBusy(new Error('database is locked'))).toBe(false);
    expect(isBusy(undefined)).toBe(false);
  });
});
