import type { DatabaseSync } from 'node:sqlite';

/** How long a statement on the store waits for another connection's lock. */
export const BUSY_TIMEOUT_MS = 2_000;

/**
 * The wait that is left on a connection whose open already waited in full. One call
 * can make a hundred writes and more, and each of them pays it.
 */
const SHORT_TIMEOUT_MS = 10;

/** How long that connection keeps the short wait, for a process that keeps it open. */
export const SHORT_WAIT_LASTS_MS = 10_000;

/** Whether SQLite refused a statement because another connection holds a lock. */
export function isBusy(error: unknown): boolean {
  const code = (error as { errcode?: unknown } | null | undefined)?.errcode;
  return typeof code === 'number' && (code & 0xff) === 5;
}

export function setBusyTimeout(db: DatabaseSync, ms: number): void {
  db.exec(`PRAGMA busy_timeout = ${String(ms)}`);
}

/**
 * Lets the writes on `db` give up almost at once for the next ten seconds. For a
 * connection that has just waited out a lock: every write after it would wait as
 * long again, one after the other.
 */
export function waitBrieflyForNow(db: DatabaseSync): void {
  setBusyTimeout(db, SHORT_TIMEOUT_MS);
  setTimeout(() => {
    try {
      setBusyTimeout(db, BUSY_TIMEOUT_MS);
    } catch {
      // The connection was closed.
    }
  }, SHORT_WAIT_LASTS_MS).unref();
}
