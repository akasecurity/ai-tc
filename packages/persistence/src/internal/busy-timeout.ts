import type { DatabaseSync } from 'node:sqlite';

/** How long a statement on the store waits for another connection's lock. */
export const BUSY_TIMEOUT_MS = 2_000;

/**
 * The wait that is left on a connection whose open already waited in full. One call
 * can make a hundred writes and more, and each of them pays it.
 */
const SHORT_TIMEOUT_MS = 10;

/** Whether SQLite refused a statement because another connection holds a lock. */
export function isBusy(error: unknown): boolean {
  const code = (error as { errcode?: unknown } | null | undefined)?.errcode;
  return typeof code === 'number' && (code & 0xff) === 5;
}

export function setBusyTimeout(db: DatabaseSync, ms: number): void {
  db.exec(`PRAGMA busy_timeout = ${String(ms)}`);
}

/**
 * Lets the writes on `db` give up almost at once. For a connection that has just
 * waited out a lock: every write after it would wait as long again, one after the
 * other. The connection is meant for one hook, and keeps this wait until it closes.
 */
export function waitBriefly(db: DatabaseSync): void {
  setBusyTimeout(db, SHORT_TIMEOUT_MS);
}
