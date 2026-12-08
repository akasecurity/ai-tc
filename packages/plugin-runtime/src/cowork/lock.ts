import { randomUUID } from 'node:crypto';
import {
  closeSync,
  existsSync,
  fstatSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import { join } from 'node:path';

import { DATA_DIR_MODE, DATA_FILE_MODE } from '@akasecurity/plugin-sdk';

/** The lock file one Cowork import run holds in the data directory. */
export const COWORK_LOCK_NAME = 'cowork-import.lock';

/** How old a lock must be before another run may take it over. */
export const COWORK_LOCK_STALE_MS = 10 * 60 * 1000;

/** What a run that took the lock needs to renew and release it. */
export interface HeldCoworkLock {
  token: string;
  /** The inode of the file this run created. */
  ino: number;
  /** Restamps the lock with `now` while it still holds this run's token. */
  renew: (now: number) => void;
}

/**
 * Takes the lock: creates the file exclusively, holding `{ pid, at, token }`.
 * A lock older than {@link COWORK_LOCK_STALE_MS} is first moved aside under a
 * unique name, so of two runs taking over the same stale lock only the one
 * whose move succeeds goes on; a run that finds it moved a live lock puts it
 * back. A lock stamped further ahead than the stale age is stale too.
 * Undefined when another run holds the lock. `onStale` runs after the
 * lock is judged stale and before it is moved.
 */
export function acquireCoworkLock(
  dataDir: string,
  now: number,
  onStale?: () => void,
): HeldCoworkLock | undefined {
  const path = join(dataDir, COWORK_LOCK_NAME);
  mkdirSync(dataDir, { recursive: true, mode: DATA_DIR_MODE });
  const created = create(path, now);
  if (created !== undefined) return created;
  if (!isStale(path, now)) return undefined;
  onStale?.();
  const aside = asideName(path);
  try {
    renameSync(path, aside);
  } catch {
    return undefined;
  }
  if (!isStale(aside, now)) {
    putBack(aside, path);
    return undefined;
  }
  removeQuietly(aside);
  return create(path, now);
}

/**
 * Releases the lock this run holds. The file is moved aside first and removed
 * only when it is this run's: it holds this run's token, or it holds no
 * readable token and is the file this run created. Any other lock is put back.
 */
export function releaseCoworkLock(dataDir: string, held: HeldCoworkLock): void {
  const path = join(dataDir, COWORK_LOCK_NAME);
  const aside = asideName(path);
  // While the lock is aside there is none in place: a run taking over in that
  // moment proceeds alongside the one the lock is put back for.
  try {
    renameSync(path, aside);
  } catch {
    return;
  }
  const token = lockToken(aside);
  const own = token === held.token || (token === undefined && inodeOf(aside) === held.ino);
  if (own) removeQuietly(aside);
  else putBack(aside, path);
}

// Creates the lock file exclusively and writes it whole; a file this run
// created but could not write is removed.
function create(path: string, now: number): HeldCoworkLock | undefined {
  let fd: number;
  try {
    fd = openSync(path, 'wx', DATA_FILE_MODE);
  } catch {
    return undefined;
  }
  const token = randomUUID();
  try {
    const ino = fstatSync(fd).ino;
    writeSync(fd, JSON.stringify({ pid: process.pid, at: now, token }));
    // Writes only into the file this run created: it must still be in place
    // and hold this run's token, and `r+` never creates one.
    const renew = (at: number): void => {
      if (inodeOf(path) !== ino || lockToken(path) !== token) return;
      try {
        writeFileSync(path, JSON.stringify({ pid: process.pid, at, token }), {
          mode: DATA_FILE_MODE,
          flag: 'r+',
        });
      } catch {
        // The lock keeps its earlier stamp.
      }
    };
    return { token, ino, renew };
  } catch {
    removeQuietly(path);
    return undefined;
  } finally {
    try {
      closeSync(fd);
    } catch {
      // Already closed.
    }
  }
}

function asideName(path: string): string {
  return `${path}.${randomUUID()}`;
}

// Restores a lock moved aside, unless a run created a new one meanwhile. On a
// filesystem that cannot link, the lock is renamed back instead while no lock
// is in place, and is otherwise left aside: it then goes stale rather than
// being lost or replacing a newer one.
function putBack(aside: string, path: string): void {
  try {
    linkSync(aside, path);
  } catch (err) {
    if (!isCode(err, 'EEXIST')) {
      if (!existsSync(path)) {
        try {
          renameSync(aside, path);
        } catch {
          // Left aside.
        }
      }
      return;
    }
    // A new lock is in place; it stands.
  }
  removeQuietly(aside);
}

function isCode(err: unknown, code: string): boolean {
  return typeof err === 'object' && err !== null && (err as { code?: unknown }).code === code;
}

function removeQuietly(path: string): void {
  try {
    rmSync(path, { force: true });
  } catch {
    // A file that cannot be removed goes stale.
  }
}

function inodeOf(path: string): number | undefined {
  try {
    return statSync(path).ino;
  } catch {
    return undefined;
  }
}

// The token a lock file holds, or undefined when it holds none or cannot be read.
function lockToken(path: string): string | undefined {
  try {
    const raw: unknown = JSON.parse(readFileSync(path, 'utf8'));
    if (typeof raw !== 'object' || raw === null) return undefined;
    const token = (raw as Record<string, unknown>).token;
    return typeof token === 'string' ? token : undefined;
  } catch {
    return undefined;
  }
}

// Whether a lock was stamped longer ago than COWORK_LOCK_STALE_MS, or further
// ahead than that (a clock that moved back).
function isStale(path: string, now: number): boolean {
  const age = now - lockTime(path);
  return age >= COWORK_LOCK_STALE_MS || age <= -COWORK_LOCK_STALE_MS;
}

// When a lock was taken: the time it records, else its file's modification time.
function lockTime(path: string): number {
  try {
    const raw: unknown = JSON.parse(readFileSync(path, 'utf8'));
    if (typeof raw === 'object' && raw !== null) {
      const at = (raw as Record<string, unknown>).at;
      if (typeof at === 'number' && Number.isFinite(at)) return at;
    }
  } catch {
    // Fall through to the file time.
  }
  try {
    return statSync(path).mtimeMs;
  } catch {
    return 0;
  }
}
