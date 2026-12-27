/**
 * Store faults a test can inject on purpose: a damaged file, a store it cannot
 * write, a write lock held by someone else, and a store with no room left.
 *
 * The store's own error classification reads one extended result code
 * (SQLITE_CONSTRAINT_UNIQUE), so every other SQLite failure arrives at the
 * fail-open paths as an indistinguishable `Error`. These injectors produce the
 * real codes from the real engine — nothing here mocks node:sqlite or the
 * filesystem — so a test can pin which failure it is actually exercising.
 *
 * Every injector either takes effect or says so: `corruptStore` verifies the
 * damage landed, and `readOnlyStore` reports whether the mode change actually
 * denies writes. On Windows chmod is a no-op for directories, and a process
 * running as root bypasses modes entirely; without that signal a read-only
 * test would pass on a store it could still write.
 */
import {
  accessSync,
  chmodSync,
  closeSync,
  constants,
  existsSync,
  openSync,
  readSync,
  rmSync,
  statSync,
  truncateSync,
  writeSync,
} from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Worker } from 'node:worker_threads';

import { DATA_FILE_MODE, dbSidecars } from '../../src/paths.ts';
import type { TempStore } from './temp-store.ts';

/**
 * Primary result codes — the low byte of the code node:sqlite reports.
 *
 * `errcode` carries the **extended** code, which is the primary code plus a
 * refinement in its high bits: SQLITE_READONLY (8) also arrives as
 * SQLITE_READONLY_DIRECTORY (1544) or SQLITE_READONLY_DBMOVED (1032), and
 * SQLITE_BUSY (5) as SQLITE_BUSY_SNAPSHOT (517). So compare with
 * `primaryCode()` to assert the class of failure, and with `sqliteErrcode()`
 * only when the refinement itself is the point.
 */
export const SQLITE_BUSY = 5;
export const SQLITE_READONLY = 8;
export const SQLITE_CORRUPT = 11;
export const SQLITE_FULL = 13;
/**
 * SQLITE_CONSTRAINT — a schema constraint refused the write. Unlike the codes
 * around it this one is not injected: it is what the engine answers when the
 * schema does its job, so it is the comparison a test asserting a constraint
 * refusal reaches for.
 *
 * It is also the code where the primary/extended distinction bites hardest.
 * FOREIGNKEY (787), UNIQUE (2067) and CHECK (275) ALL reduce to 19, so this
 * constant says a constraint fired and never which one. A test whose subject is
 * a particular constraint wants the extended code below instead — otherwise the
 * only thing separating a foreign-key refusal from a UNIQUE one is the message
 * text, which is what this section tells callers not to assert on.
 */
export const SQLITE_CONSTRAINT = 19;
export const SQLITE_NOTADB = 26;
/** SQLITE_CONSTRAINT_FOREIGNKEY — a reference pointed at a row that is not there. */
export const SQLITE_CONSTRAINT_FOREIGNKEY = 787;
/** SQLITE_READONLY_DIRECTORY — the db is fine, its directory is not writable. */
export const SQLITE_READONLY_DIRECTORY = 1544;

/** The `errcode` node:sqlite carries on an error, or undefined for anything else. */
export function sqliteErrcode(err: unknown): number | undefined {
  return err instanceof Error ? (err as { errcode?: number }).errcode : undefined;
}

/**
 * The primary result code behind whatever refinement SQLite attached — the
 * comparison to use against the `SQLITE_*` constants above.
 */
export function primaryCode(err: unknown): number | undefined {
  const code = sqliteErrcode(err);
  return code === undefined ? undefined : code & 0xff;
}

// ---------------------------------------------------------------------------
// Corruption
// ---------------------------------------------------------------------------

/**
 * How to damage a store. Each mode fails at a different point, which is the
 * reason to have all three:
 *
 * - `truncate` — the file keeps a valid header but loses its pages, so a read
 *   raises SQLITE_CORRUPT.
 * - `header` — the magic string is gone, so SQLite refuses the file outright
 *   with SQLITE_NOTADB, before any query runs.
 * - `page` — the b-tree page header of the store's second page changes, so the
 *   page no longer declares a valid type. The store opens, and rows outside
 *   the damaged page still read, so only `PRAGMA integrity_check` notices.
 *   This is the quiet one, and the one a fail-open caller is most likely to
 *   carry on through.
 */
export type CorruptionMode = 'truncate' | 'header' | 'page';

/** Bytes kept by `truncate` — enough for the 100-byte header, not the pages. */
const TRUNCATE_TO_BYTES = 1024;
/** SQLite stores the page size at header offset 16, big-endian, 2 bytes. */
const PAGE_SIZE_OFFSET = 16;

function readPageSize(file: string): number {
  const fd = openSync(file, 'r');
  try {
    const header = Buffer.alloc(2);
    readSync(fd, header, 0, 2, PAGE_SIZE_OFFSET);
    const encoded = header.readUInt16BE(0);
    // A page size of 65536 is stored as 1.
    return encoded === 1 ? 65536 : encoded;
  } finally {
    closeSync(fd);
  }
}

function flipByteAt(file: string, offset: number): void {
  const fd = openSync(file, 'r+');
  try {
    const byte = Buffer.alloc(1);
    readSync(fd, byte, 0, 1, offset);
    writeSync(fd, Buffer.from([byte.readUInt8(0) ^ 0xff]), 0, 1, offset);
  } finally {
    closeSync(fd);
  }
}

/** True when the store is damaged in a way SQLite will report. */
function isDamaged(file: string): boolean {
  let db: DatabaseSync | undefined;
  try {
    db = new DatabaseSync(file);
    const row = db.prepare('PRAGMA integrity_check').get() as
      { integrity_check?: string } | undefined;
    return row?.integrity_check !== 'ok';
  } catch {
    // Refused at open or at the first read — damaged, and loudly so.
    return true;
  } finally {
    try {
      db?.close();
    } catch {
      // Already torn down by the failure above.
    }
  }
}

export interface CorruptStoreOptions {
  /**
   * The store the file belongs to. Given one, the no-open-handle precondition
   * below is checked rather than described — pass it wherever you have it.
   */
  store?: Pick<TempStore, 'openHandleCount'>;
}

/**
 * Damage a real store at a fixed offset — same input, same bytes changed, every
 * run. The store must have no open handle: the DB sidecars are removed first,
 * and pulling them out from under a live connection makes the resulting damage
 * depend on that connection's cached pages, which costs the determinism above.
 * Pass `store` and that precondition is enforced.
 *
 * Throws if the damage did not take, so a corrupted-store test can never pass
 * against a healthy store.
 */
export function corruptStore(
  file: string,
  mode: CorruptionMode = 'truncate',
  opts: CorruptStoreOptions = {},
): void {
  if (!existsSync(file)) {
    throw new Error(`corruptStore(): no store at ${file}`);
  }
  const live = opts.store?.openHandleCount() ?? 0;
  if (live > 0) {
    throw new Error(
      `corruptStore(): ${String(live)} handle(s) still open on ${file} — close them first, or the sidecars removed below are pulled out from under a live connection.`,
    );
  }
  for (const sidecar of dbSidecars(file)) {
    if (existsSync(sidecar)) rmSync(sidecar);
  }

  switch (mode) {
    case 'truncate': {
      const size = statSync(file).size;
      if (size <= TRUNCATE_TO_BYTES) {
        throw new Error(
          `corruptStore('truncate'): ${file} is ${String(size)} bytes, already at or below the ${String(TRUNCATE_TO_BYTES)}-byte target — write to the store first.`,
        );
      }
      truncateSync(file, TRUNCATE_TO_BYTES);
      break;
    }
    case 'header': {
      // Byte 0 of the "SQLite format 3\0" magic string.
      flipByteAt(file, 0);
      break;
    }
    case 'page': {
      const pageSize = readPageSize(file);
      // Byte 0 of page 2 — the b-tree page type. Page 1 is left alone: damaging
      // it would take the file header with it and fail at open instead.
      const offset = pageSize;
      if (statSync(file).size <= offset) {
        throw new Error(
          `corruptStore('page'): ${file} is a single page — write enough rows to reach a second page first.`,
        );
      }
      flipByteAt(file, offset);
      break;
    }
  }

  if (!isDamaged(file)) {
    throw new Error(`corruptStore('${mode}'): ${file} still reads as a healthy store.`);
  }
}

// ---------------------------------------------------------------------------
// Read-only
// ---------------------------------------------------------------------------

export interface ReadOnlyStore {
  /**
   * Whether the mode change actually denies writes. False where the platform
   * ignores POSIX modes, or the process can write regardless — a test that
   * asserts read-only behaviour should skip rather than pass on a writable
   * store.
   */
  readonly effective: boolean;
  /** Put the original modes back. Idempotent. */
  restore(): void;
}

export interface ReadOnlyStoreOptions {
  /** Tighten the containing directory too — see below. */
  includeDir?: boolean;
  /**
   * Tighten the containing directory and NOTHING else, leaving the store and
   * its sidecars writable. Implies `includeDir`.
   *
   * The narrow fault: nothing may CREATE a file here, while a handle opened
   * before the tighten writes on undisturbed. That separates a path which has
   * to stage a new file (a snapshot's `.bak.partial`, a DELETE-mode rollback
   * journal) from one that only appends to a sidecar that already exists (a
   * WAL-mode transaction) — so a test can fail the first while leaving the
   * second working, and attribute what it observes to the right one. Tightening
   * the file as well would stop both, and the assertion could no longer tell
   * which had deferred.
   */
  dirOnly?: boolean;
  /**
   * Register `restore()` for teardown, most conveniently the temp store's own
   * `onCleanup`. Without it the caller owns the restore, and a body that
   * throws leaves a tree that cannot be deleted.
   */
  onCleanup?: (fn: () => void) => void;
}

/** Read-only for the owner, and nobody else: the 0600 store stays owner-only. */
const READ_ONLY_FILE_MODE = 0o400;
/** The directory equivalent — owner may traverse and list, not create. */
const READ_ONLY_DIR_MODE = 0o500;

/**
 * Make a store unwritable by mode. The db and any sidecars go to 0400.
 *
 * Read-only for the owner alone, not 0444: `aka.db` holds prompt and file
 * content and the package writes it 0600 everywhere else, so a test has no
 * reason to widen it to the world on the way to denying a write.
 *
 * With `includeDir`, the containing directory goes to 0500 as well, which is
 * the harsher case: in WAL mode SQLite needs to create the -wal/-shm sidecars,
 * so it fails at open with SQLITE_READONLY_DIRECTORY rather than at the first
 * write. Without it, reads keep working and only writes raise SQLITE_READONLY.
 *
 * With `dirOnly`, the directory alone goes to 0500 and the store keeps its own
 * mode. A handle opened before that still writes through — a descriptor carries
 * the permission it was opened with — so the fault reaches only what has to
 * CREATE a file: a snapshot staging its `.bak.partial`, or a DELETE-mode
 * rollback journal. A WAL-mode transaction appending to a `-wal` that already
 * exists is untouched. That asymmetry is the point: it lets a test fail one
 * path while the other keeps working, instead of stopping both and being unable
 * to say which one deferred.
 *
 * `includeDir` reaches a raw handle, not `openLocalDatabase`: that path calls
 * `ensureDataDirSync` first, which chmods the data dir back to 0700 — an owner
 * can always widen their own directory again — so only the file mode is left
 * to bite by the time SQLite sees it.
 *
 * `restore()` must run before the tree is deleted: pass `onCleanup`, or call it
 * yourself from a `finally`.
 */
export function readOnlyStore(file: string, opts: ReadOnlyStoreOptions = {}): ReadOnlyStore {
  // Without this, an absent file tightens nothing, `original` stays empty, and
  // `[].every(...)` reports `effective: true` — the vacuous pass this helper
  // exists to prevent, handed to a caller that then asserts read-only
  // behaviour against a store it can freely write.
  if (!existsSync(file)) {
    throw new Error(`readOnlyStore(): no store at ${file}`);
  }
  const includeDir = opts.includeDir === true || opts.dirOnly === true;
  const targets =
    opts.dirOnly === true ? [] : [file, ...dbSidecars(file)].filter((path) => existsSync(path));
  const dir = dirname(file);
  const original = new Map<string, number>();

  const tighten = (path: string, mode: number): void => {
    // Permission bits only: `st_mode` carries the file-type bits too, and
    // POSIX leaves chmod's behaviour for those unspecified. Linux and macOS
    // mask them, so handing the whole thing back happens to work — but 0o7777
    // is what the API actually takes.
    original.set(path, statSync(path).mode & 0o7777);
    chmodSync(path, mode);
  };

  for (const path of targets) tighten(path, READ_ONLY_FILE_MODE);
  if (includeDir) tighten(dir, READ_ONLY_DIR_MODE);

  // A mode that still permits writing protects nothing; report that rather
  // than let a caller assert against a store it can freely write.
  const denied = (path: string): boolean => {
    try {
      accessSync(path, constants.W_OK);
      return false;
    } catch {
      return true;
    }
  };
  // `.every()` on an empty list is `true`, which would report a fault that
  // touched nothing as effective — the same vacuous pass the absent-store
  // guard above exists to prevent, reached by a different route.
  const tightened = [...original.keys()];
  const effective = tightened.length > 0 && tightened.every(denied);

  let restored = false;
  const readOnly: ReadOnlyStore = {
    effective,
    restore(): void {
      if (restored) return;
      restored = true;
      // The directory first: everything else lives inside it.
      if (includeDir) {
        const mode = original.get(dir);
        try {
          if (mode !== undefined) chmodSync(dir, mode);
        } catch {
          // A directory left tightened would strand the whole temp tree, but
          // there is nothing further to try here.
        }
      }
      for (const path of targets) {
        const mode = original.get(path);
        try {
          if (mode !== undefined) chmodSync(path, mode);
        } catch {
          // Already gone, or a platform that never applied the mode.
        }
      }
      // Sidecars SQLite created WHILE the store was read-only have no original
      // mode to put back — and they are born at the db file's mode, so they
      // arrive at 0400 and the target list above has never heard of them.
      // Leaving them is not a cosmetic miss: the db reads writable again while
      // its -wal does not, so the next open gets past `PRAGMA journal_mode`
      // and dies deep inside the migration applier instead. Hand them the mode
      // the product holds its sidecars at (`tightenPerms` → DATA_FILE_MODE),
      // not the db's observed mode — those agree only while every fixture is
      // 0600, and a 0640 db would otherwise mint sidecars at a mode
      // `tightenPerms` can never produce while the self-test asserts the
      // constant.
      // Not under `dirOnly`: that mode tightens nothing but the directory, so
      // the store keeps its own permission throughout and SQLite never mints a
      // sidecar at 0400 — the only state this loop exists for. Without the
      // guard `original` holds no sidecar, the skip below never fires, and
      // every PRE-EXISTING sidecar is chmod'd to a mode the injector never set,
      // which is the opposite of what `dirOnly` promises.
      for (const sidecar of opts.dirOnly === true ? [] : dbSidecars(file)) {
        if (original.has(sidecar) || !existsSync(sidecar)) continue;
        try {
          chmodSync(sidecar, DATA_FILE_MODE);
        } catch {
          // Vanished between the check and here, or a platform without modes.
        }
      }
    },
  };
  opts.onCleanup?.(() => {
    readOnly.restore();
  });
  return readOnly;
}

// ---------------------------------------------------------------------------
// Write lock held elsewhere
// ---------------------------------------------------------------------------

const STATE = 0;
const RELEASE = 1;

const STATE_HELD = 1;
const STATE_FAILED = 3;

export interface StoreLock {
  /**
   * Give the write lock back and wait until the holder has let go. Idempotent,
   * and a no-op once `holdMs` has already elapsed.
   *
   * It returns only after the holder has closed its handle, so a temp store
   * torn down straight afterwards has no connection left on the file — Windows
   * refuses to delete one that is still open. If the holder does not report
   * back within `readyTimeoutMs` this throws rather than return, because the
   * handle may still be open and a silent return would hand back exactly the
   * guarantee it failed to keep.
   */
  release(): void;
}

export interface LockStoreOptions {
  /**
   * Hold for this long, then release without being asked. Leave it out to hold
   * until `release()`.
   *
   * A hold longer than the store's `busy_timeout` makes another writer fail
   * with SQLITE_BUSY; a shorter one makes it wait and then succeed. Both are
   * worth pinning — one proves the timeout has a limit, the other proves it
   * does its job.
   *
   * On this path the holder lets go on its own, and the caller is not told
   * when: the victim's write goes through the moment the ROLLBACK lands, one
   * statement before the holder closes its handle. Deleting the tree in that
   * window fails on Windows, where an open file cannot be unlinked. Call
   * `release()` — which waits for the close — or pass `onCleanup`.
   */
  holdMs?: number;
  /** How long to wait for the lock to be taken before giving up. */
  readyTimeoutMs?: number;
  /** `busy_timeout` for the holder's own handle while it takes the lock. */
  busyTimeoutMs?: number;
  /**
   * Hold the database file EXCLUSIVELY (`locking_mode = EXCLUSIVE`) instead of
   * taking the write lock. That blocks readers as well as writers, and with
   * them the first statement of an open — the state a WAL store is in while
   * its last connection checkpoints and deletes the log on close.
   */
  exclusive?: boolean;
  /**
   * Register `release()` for teardown, most conveniently the temp store's own
   * `onCleanup`. Without it, a body that throws while the lock is held leaks
   * the holder thread and its open handle on the store.
   */
  onCleanup?: (fn: () => void) => void;
}

/**
 * Take the store's write lock (`BEGIN IMMEDIATE`) on another thread and return
 * once it is held.
 *
 * node:sqlite is synchronous, so a lock held on the calling thread could never
 * be contended — the thread would be inside the holder, not the victim. A
 * worker thread holds it instead, and the handshake is a blocking
 * `Atomics.wait` rather than a poll or a sleep, so "the lock is up" is settled
 * before this function returns and the victim can never start early.
 *
 * Two things to know before pointing this at the product's own paths:
 *
 * - **Open the victim's handle first.** `openLocalDatabase` writes on the way
 *   in (`PRAGMA journal_mode = WAL`, then the migration and `ensure*` passes),
 *   so opening under a held lock does not merely block — it fails with
 *   SQLITE_BUSY once `busy_timeout` runs out, unless it asks for
 *   `readWhileLocked`.
 * - **Each contended write costs the full `busy_timeout`**, 2000 ms for a
 *   `LocalDatabase`. A suite that contends often enough will outrun vitest's
 *   per-test timeout long before it runs out of assertions.
 */
export function lockStore(file: string, opts: LockStoreOptions = {}): StoreLock {
  const readyTimeoutMs = opts.readyTimeoutMs ?? 10_000;
  const shared = new SharedArrayBuffer(2 * Int32Array.BYTES_PER_ELEMENT);
  const signal = new Int32Array(shared);

  const worker = new Worker(new URL('./lock-worker.ts', import.meta.url), {
    workerData: {
      file,
      busyTimeoutMs: opts.busyTimeoutMs ?? 2000,
      holdMs: opts.holdMs ?? null,
      exclusive: opts.exclusive ?? false,
      shared,
    },
  });
  // The lock must not be what keeps the test process alive.
  worker.unref();
  worker.on('error', () => {
    // The state slots carry every failure this helper reports. Without a
    // listener Node re-raises a worker error on this thread instead, long
    // after the call that started it returned.
    void worker.terminate();
  });

  Atomics.wait(signal, STATE, 0, readyTimeoutMs);
  const state = Atomics.load(signal, STATE);
  if (state !== STATE_HELD) {
    void worker.terminate();
    throw new Error(
      state === STATE_FAILED
        ? `lockStore(): the holder could not take the write lock on ${file}`
        : // This thread was parked in Atomics.wait the whole time, so the
          // worker's 'error' event could not be delivered — a holder that
          // never loaded and one that never got the lock look identical here.
          `lockStore(): no word from the holder for ${file} within ${String(readyTimeoutMs)}ms — it never took the write lock, or the worker failed to start.`,
    );
  }

  let released = false;
  const lock: StoreLock = {
    release(): void {
      if (released) return;
      released = true;
      Atomics.store(signal, RELEASE, 1);
      Atomics.notify(signal, RELEASE);
      // Returns immediately once the holder has moved off STATE_HELD, including
      // when it already released itself after holdMs.
      const settled = Atomics.wait(signal, STATE, STATE_HELD, readyTimeoutMs);
      void worker.terminate();
      if (settled === 'timed-out') {
        throw new Error(
          `lockStore(): the holder on ${file} did not report letting go within ${String(readyTimeoutMs)}ms — its handle may still be open on the store.`,
        );
      }
    },
  };
  opts.onCleanup?.(() => {
    lock.release();
  });
  return lock;
}

// ---------------------------------------------------------------------------
// No room left
// ---------------------------------------------------------------------------

export interface FilledStore {
  /** Lift the cap. Idempotent. */
  restore(): void;
}

/**
 * Cap how far a store may grow on this handle, so the next write that needs a
 * new page raises SQLITE_FULL from the engine itself — no mount, no elevated
 * privileges, and no stand-in for node:sqlite.
 *
 * The cap belongs to the connection, not the file: another handle on the same
 * store is unaffected, so this fills the store for the handle passed in and
 * that handle only. A genuinely full filesystem stays out of reach in CI.
 *
 * That connection scope is what decides its reach, and every product write path
 * is now inside it. A repository constructed over a raw handle takes the cap
 * (`SqliteAuditEventsRepository(raw)`, the `activity.test.ts` pattern), and so
 * does `applyMigrations`. The blanket fail-open closures in `database.ts`
 * (`recordCapture`, `ensureInventory`, `recordConfigScan`, `recordProjectFiles`,
 * `reconcileWorktreeProjects`) close over the connection `openLocalDatabase`
 * opened, so they are reached by capping THAT connection —
 * `db[UNSAFE_TEST_ONLY_RAW_HANDLE]`, the test-only seam on `LocalDatabase`.
 * `test/faults/disk-full.test.ts` drives all three shapes.
 *
 * Passing a second handle on the same file instead is the mistake to avoid: it
 * carries none of the cap, so the facade writes on undisturbed and every
 * "the write was dropped" assertion holds because nothing was ever refused.
 */
export function fillStore(db: DatabaseSync, opts: { headroomPages?: number } = {}): FilledStore {
  const readPragma = (name: string): number => {
    const row = db.prepare(`PRAGMA ${name}`).get() as Record<string, unknown> | undefined;
    const value = row?.[name];
    if (typeof value !== 'number') {
      throw new Error(`fillStore(): PRAGMA ${name} returned no value`);
    }
    return value;
  };

  const previousMax = readPragma('max_page_count');
  const cap = readPragma('page_count') + (opts.headroomPages ?? 2);
  db.prepare(`PRAGMA max_page_count = ${String(cap)}`).get();

  let restored = false;
  return {
    restore(): void {
      if (restored) return;
      restored = true;
      db.prepare(`PRAGMA max_page_count = ${String(previousMax)}`).get();
    },
  };
}
