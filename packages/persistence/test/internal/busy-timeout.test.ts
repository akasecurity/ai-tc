import { DatabaseSync } from 'node:sqlite';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  BUSY_TIMEOUT_MS,
  isBusy,
  setBusyTimeout,
  SHORT_WAIT_LASTS_MS,
  waitBrieflyForNow,
} from '../../src/internal/busy-timeout.ts';

describe('waitBrieflyForNow', () => {
  let db: DatabaseSync;
  const wait = (): unknown => Object.values(db.prepare('PRAGMA busy_timeout').get() ?? {})[0];

  beforeEach(() => {
    vi.useFakeTimers();
    db = new DatabaseSync(':memory:');
    setBusyTimeout(db, BUSY_TIMEOUT_MS);
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('shortens the wait, and gives the full one back after ten seconds', () => {
    waitBrieflyForNow(db);
    const short = Number(wait());
    expect(short).toBeGreaterThan(0);
    // A call that blocks a hundred values makes a hundred writes, one after the other.
    expect(100 * short).toBeLessThan(BUSY_TIMEOUT_MS);
    vi.advanceTimersByTime(SHORT_WAIT_LASTS_MS - 1);
    expect(wait()).toBe(short);
    vi.advanceTimersByTime(1);
    expect(wait()).toBe(BUSY_TIMEOUT_MS);
    db.close();
  });

  it('leaves a connection that was closed meanwhile alone', () => {
    waitBrieflyForNow(db);
    db.close();
    expect(() => vi.advanceTimersByTime(SHORT_WAIT_LASTS_MS)).not.toThrow();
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
