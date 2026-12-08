import { randomUUID } from 'node:crypto';
import {
  closeSync,
  fstatSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeSync,
} from 'node:fs';
import { join } from 'node:path';

import { DATA_DIR_MODE, DATA_FILE_MODE } from '@akasecurity/plugin-sdk';

/** The lock file one Cowork import run holds in the data directory. */
export const COWORK_LOCK_NAME = 'cowork-import.lock';

/** How old a lock must be before another run may take it over. */
export const COWORK_LOCK_STALE_MS = 10 * 60 * 1000;

/** What a run that took the lock needs to release it: its token and the file's inode. */
export interface HeldCoworkLock {
  token: string;
  ino: number;
}

/**
 * Takes the lock: creates the file exclusively, holding `{ pid, at, token }`.
 * A lock older than {@link COWORK_LOCK_STALE_MS} is first moved aside under a
 * unique name, so of two runs taking over the same stale lock only the one
 * whose move succeeds goes on; a run that finds it moved a live lock puts it
 * back. Undefined when another run holds the lock. `onStale` runs after the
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
  if (now - lockTime(path) < COWORK_LOCK_STALE_MS) return undefined;
  onStale?.();
  const aside = asideName(path);
  try {
    renameSync(path, aside);
  } catch {
    return undefined;
  }
  if (now - lockTime(aside) < COWORK_LOCK_STALE_MS) {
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
    return { token, ino };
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
// filesystem that cannot link, the lock is renamed back instead, and left
// aside when that fails too: it then goes stale rather than being lost.
function putBack(aside: string, path: string): void {
  try {
    linkSync(aside, path);
  } catch (err) {
    if (!isCode(err, 'EEXIST')) {
      try {
        renameSync(aside, path);
      } catch {
        // Left aside.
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
