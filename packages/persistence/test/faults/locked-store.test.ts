/**
 * Another process holding the store's write lock for longer than we will wait.
 *
 * This is the fault the product's architecture makes ordinary rather than
 * exotic: three processes share one file, `busy_timeout` is the entire
 * contention mitigation, and there is no retry or backoff anywhere behind it.
 * Past that timeout the write is simply dropped, and nothing counts it.
 *
 * Every contended write here costs a full `busy_timeout` (2 s for a
 * `LocalDatabase`), so the contended count per test is kept deliberately small.
 * A raw handle sets no `busy_timeout` at all and is refused immediately, which
 * is why the code-level assertions use one.
 */
import { DatabaseSync } from 'node:sqlite';

import { SQLITE_MIGRATIONS } from '@akasecurity/schema';
import { describe, expect, it, vi } from 'vitest';

import { openLocalDatabase } from '../../src/database.ts';
import { sourceProjectId } from '../../src/ids.ts';
import { failOpenTransaction } from '../../src/internal/transactions.ts';
import { LEGACY_BACKFILL_MAX_ROWS_PER_CALL } from '../../src/migrations.ts';
import { SqlitePoliciesRepository } from '../../src/repositories/policies.ts';
import { captureEvent, captureFinding } from '../helpers/capture-fixtures.ts';
import { errorFrom } from '../helpers/errors.ts';
import { lockStore, primaryCode, SQLITE_BUSY } from '../helpers/fault-injection.ts';
import { useTempStore } from '../helpers/temp-store.ts';
import { assertNoOpenTransaction } from '../helpers/transactions.ts';

// One store PER DESCRIBE, because these cases do not all want the same setup.
// Rebuilding the schema per test costs ~7x seeding the migrated template
// (measured 11.4ms against 1.6ms), and the Windows leg charges roughly 30x that
// again — which is what put this file at its per-test ceiling. A describe whose
// SUBJECT is the open path or a migration cannot take the template: a
// pre-migrated store would leave its assertions holding for a reason the case
// is not about, and a vacuous pass is worse than the timeout it replaces.

describe('a capture that loses the write lock', () => {
  // Subject is a fault on a store that is already open.
  const store = useTempStore('aka-fault-locked-capture-', { migrated: true });

  it('drops the event silently — no throw, no row, no signal', async () => {
    const db = store.open();
    const seeded = captureEvent();
    db.recordCapture(seeded, [captureFinding(seeded.id)]);
    const before = (await db.findings.recentFindings()).length;

    // The victim's handle is opened first on purpose: `openLocalDatabase`
    // writes on the way in, so opening under a held lock fails outright rather
    // than reaching the write this case is about.
    const lock = lockStore(store.dbFile, { onCleanup: store.onCleanup });
    const lost = captureEvent();
    const err = errorFrom(() => {
      db.recordCapture(lost, [captureFinding(lost.id)]);
    });
    lock.release();

    // Fail-open holds: the host session never learns anything went wrong.
    expect(err).toBeUndefined();
    // And this is the cost of it. The event is gone, and the store carries no
    // counter, no marker and no log line saying so — an audit trail with a
    // hole in it that reads exactly like one without.
    expect((await db.findings.recentFindings()).length).toBe(before);
  });

  it('keeps serving reads while the writer is locked out', async () => {
    const db = store.open();
    const seeded = captureEvent();
    db.recordCapture(seeded, [captureFinding(seeded.id)]);

    const lock = lockStore(store.dbFile, { onCleanup: store.onCleanup });
    // The dropped write comes FIRST: reading while a lock is merely held
    // proves nothing, because `BEGIN IMMEDIATE` takes RESERVED, which blocks
    // no reader in any journal mode. What has to be shown is that a reader
    // still answers on a connection that has just lost a write on this store —
    // the dashboard and `aka stats` staying accurate about what is already
    // there while captures are being dropped.
    const lost = captureEvent();
    db.recordCapture(lost, [captureFinding(lost.id)]);
    const health = await db.findings.healthSummary();
    lock.release();

    expect(health.findings).toBe(1);
  });

  it('records normally again as soon as the lock is gone', async () => {
    // The positive control: the drop above was the contention, not a store
    // this suite had already broken.
    const db = store.open();
    const lock = lockStore(store.dbFile, { onCleanup: store.onCleanup });
    const lost = captureEvent();
    db.recordCapture(lost, [captureFinding(lost.id)]);
    lock.release();

    const kept = captureEvent();
    db.recordCapture(kept, [captureFinding(kept.id)]);
    expect((await db.findings.recentFindings()).length).toBe(1);
  });
});

describe('the SQLITE_BUSY fail-open branch', () => {
  // Subject is the fail-open branch, reached through a raw handle.
  const store = useTempStore('aka-fault-locked-branch-', { migrated: true });

  it('names the failure as contention when the caller does not swallow it', () => {
    store.open().close();
    // A raw handle carries no `busy_timeout`, so it is refused at once instead
    // of waiting the 2 s a `LocalDatabase` would — the same code, without
    // paying for it.
    const raw = store.openRaw();
    const lock = lockStore(store.dbFile, { onCleanup: store.onCleanup });

    const err = errorFrom(() => {
      raw.exec('BEGIN IMMEDIATE');
    });
    lock.release();

    expect(primaryCode(err)).toBe(SQLITE_BUSY);
  });

  it('is swallowed by the shared envelope, which reports only that nothing committed', () => {
    store.open().close();
    const raw = store.openRaw();
    const lock = lockStore(store.dbFile, { onCleanup: store.onCleanup });

    const committed = failOpenTransaction(
      raw,
      () => {
        raw.exec('CREATE TABLE fault_probe (id INTEGER PRIMARY KEY)');
      },
      'IMMEDIATE',
    );
    lock.release();

    // Indistinguishable from a full disk, a read-only store, or a caller bug —
    // all four arrive here as `false`, and the sites in `database.ts` that call
    // this discard it.
    expect(committed).toBe(false);
    // True by construction rather than by containment: `withTransaction` issues
    // its BEGIN OUTSIDE the try, so a contended `BEGIN IMMEDIATE` throws before
    // the ROLLBACK branch is reachable. The branch that unwinds a transaction
    // that DID open is pinned in `readonly-store.test.ts` instead — it is the
    // one fault whose failure lands inside `fn()`. Kept here because a
    // transaction left open by any path would be worse than the fault.
    assertNoOpenTransaction(raw);
  });
});

describe('opening a store whose write lock is held', () => {
  // The OPEN PATH is this describe's subject, so it keeps the full open.
  const store = useTempStore('aka-fault-locked-open-');

  it('fails rather than blocking forever, because the open itself writes', () => {
    store.open().close();
    const lock = lockStore(store.dbFile, { onCleanup: store.onCleanup });

    // `PRAGMA journal_mode = WAL`, the migration applier and the `ensure*`
    // passes all write, so a contended open is refused once `busy_timeout`
    // runs out. The caller has no store then — which is the one failure it can
    // still turn into a message to the user.
    const err = errorFrom(() => openLocalDatabase(store.dataDir));
    lock.release();

    expect(err).toBeDefined();
    expect(primaryCode(err)).toBe(SQLITE_BUSY);
  });

  it('opens normally once the lock is released', () => {
    // The positive control for the refusal above.
    store.open().close();
    const lock = lockStore(store.dbFile, { onCleanup: store.onCleanup });
    lock.release();

    const db = openLocalDatabase(store.dataDir);
    expect(db).toBeDefined();
    db.close();
  });
});

describe('opening a store for reading while its write lock is held', () => {
  // The OPEN PATH is this describe's subject, so it keeps the full open.
  const store = useTempStore('aka-fault-locked-read-');
  const openToRead = () => openLocalDatabase(store.dataDir, { readWhileLocked: true });

  it('opens and reads, and no write after that waits as long again', async () => {
    const seed = store.open();
    const seeded = captureEvent();
    seed.recordCapture(seeded, [captureFinding(seeded.id)]);
    seed.close();
    const lock = lockStore(store.dbFile, { onCleanup: store.onCleanup });

    const start = performance.now();
    const db = openToRead();
    const opened = performance.now();
    for (let i = 0; i < 5; i += 1) {
      const lost = captureEvent();
      db.recordCapture(lost, [captureFinding(lost.id)]);
    }
    // The open waited in full once. Five writes that did so would take five times as long.
    expect(performance.now() - opened).toBeLessThan(2 * (opened - start));
    expect(await db.findings.recentFindings()).toHaveLength(1);
    lock.release();

    // The control: the same handle writes once the lock is gone.
    const kept = captureEvent();
    db.recordCapture(kept, [captureFinding(kept.id)]);
    expect(await db.findings.recentFindings()).toHaveLength(2);
    db.close();
  });

  it('leaves a category the user chose alone when the lock ends during the open', () => {
    store.open().close();
    const raw = store.openRaw();
    // A choice an earlier build saved: the seeded action, on a row made long after
    // the seeding, with equal timestamps.
    raw.exec(
      `UPDATE policies SET action = 'warn', created_at = created_at + 120000,
              updated_at = created_at + 120000
        WHERE json_extract(target, '$.category') = 'secret'`,
    );
    const lock = lockStore(store.dbFile, { onCleanup: store.onCleanup });
    // The lock ends between the two passes that seeding makes over such rows.
    const passes = SqlitePoliciesRepository.prototype as unknown as {
      markEarlierChoices: () => void;
    };
    const mark = passes.markEarlierChoices;
    const spy = vi.spyOn(passes, 'markEarlierChoices').mockImplementation(function (this: unknown) {
      mark.call(this);
      lock.release();
    });

    openToRead().close();
    spy.mockRestore();
    lock.release();

    const row = raw
      .prepare("SELECT action FROM policies WHERE json_extract(target, '$.category') = 'secret'")
      .get();
    expect(row).toEqual({ action: 'warn' });
  });

  // Opens past a held lock that ends the moment the open has waited for it in vain.
  // The rest of the open could write then, so what it leaves alone it has skipped.
  const openPastLock = (): void => {
    const lock = lockStore(store.dbFile, { onCleanup: store.onCleanup });
    const prototype: { exec: (sql: string) => void } = DatabaseSync.prototype;
    const exec = prototype.exec;
    let refused = 0;
    const spy = vi.spyOn(DatabaseSync.prototype, 'exec').mockImplementation(function (
      this: DatabaseSync,
      sql: string,
    ) {
      try {
        exec.call(this, sql);
      } catch (error) {
        refused += 1;
        lock.release();
        throw error;
      }
    });
    try {
      const db = openToRead();
      expect(db.openedWhileLocked).toBe(true);
      db.close();
    } finally {
      spy.mockRestore();
      lock.release();
    }
    expect(refused).toBe(1);
  };

  it('leaves the repair of project ids to the next open', () => {
    store.open().close();
    const raw = store.openRaw();
    const url = 'https://github.com/acme/app.git';
    raw
      .prepare(
        `INSERT INTO source_project (id, url, name, attributes, first_seen, last_seen)
         VALUES ('earlier-id', ?, 'app', '{}', 100, 200)`,
      )
      .run(url);
    const ids = () => raw.prepare('SELECT id FROM source_project').all();

    openPastLock();
    expect(ids()).toEqual([{ id: 'earlier-id' }]);

    store.open().close();
    expect(ids()).toEqual([{ id: sourceProjectId(url) }]);
  });

  it('leaves the seeding of the categories to the next open', () => {
    store.open().close();
    const raw = store.openRaw();
    const seeds = () => raw.prepare('SELECT target, action FROM policies ORDER BY target').all();
    const seeded = seeds();
    expect(seeded).not.toEqual([]);
    raw.exec('DELETE FROM policies');

    openPastLock();
    expect(seeds()).toEqual([]);

    store.open().close();
    expect(seeds()).toEqual(seeded);
  });

  it('leaves the copy of legacy history to the next open', () => {
    // A store from before the copy existed, holding one row more than an open copies.
    const raw = store.openRaw();
    raw.exec('PRAGMA synchronous = OFF');
    for (const migration of SQLITE_MIGRATIONS) {
      if (migration.tag === '0013_legacy_history_backfill_support') continue;
      if (migration.tag === '0014_drop_legacy_events_findings') continue;
      raw.exec(migration.sql);
    }
    const insert = raw.prepare(
      `INSERT INTO events (id, source_tool, kind, occurred_at, content_hash, content)
       VALUES (?, 'claude-code', 'prompt', ?, 'h', 'c')`,
    );
    raw.exec('BEGIN');
    for (let i = 0; i <= LEGACY_BACKFILL_MAX_ROWS_PER_CALL; i += 1)
      insert.run(`ev-${String(i)}`, i);
    raw.exec('COMMIT');
    store.open().close();
    const copied = () => ({
      legacy: raw.prepare('SELECT count(*) AS n FROM events').get(),
      watermark: raw
        .prepare("SELECT last_rowid AS r FROM legacy_copy_watermark WHERE source = 'events'")
        .get(),
    });
    const before = copied();
    expect(before).toEqual({
      legacy: { n: LEGACY_BACKFILL_MAX_ROWS_PER_CALL + 1 },
      watermark: { r: LEGACY_BACKFILL_MAX_ROWS_PER_CALL },
    });

    openPastLock();
    expect(copied()).toEqual(before);

    store.open().close();
    expect(copied().watermark).toEqual({ r: LEGACY_BACKFILL_MAX_ROWS_PER_CALL + 1 });
  });

  it('still fails when the open has something to write', () => {
    store.open().close();
    const raw = store.openRaw();
    raw.exec('DELETE FROM _pack_write_gate');
    raw.close();
    const lock = lockStore(store.dbFile, { onCleanup: store.onCleanup });
    const err = errorFrom(openToRead);
    lock.release();
    expect(primaryCode(err)).toBe(SQLITE_BUSY);
  });

  it('still fails when another connection holds the store exclusively', () => {
    store.open().close();
    const lock = lockStore(store.dbFile, { exclusive: true, onCleanup: store.onCleanup });
    const err = errorFrom(openToRead);
    lock.release();
    expect(primaryCode(err)).toBe(SQLITE_BUSY);
  });
});

// The state a WAL store is in while its last connection closes: that connection
// checkpoints the log and deletes it under an EXCLUSIVE lock on the database
// file, and for that stretch no other connection can take even a shared lock.
// With many short-lived hook processes on one store this happens on almost
// every hook exit, so an open has to wait it out rather than fail.
describe('opening a store another connection holds exclusively', () => {
  // The OPEN PATH is this describe's subject, so it keeps the full open.
  const store = useTempStore('aka-fault-exclusive-open-');

  it('refuses a handle with no busy timeout at once — the condition is real', () => {
    // The positive control for the case below: the hold refuses the very
    // statement the open begins with, immediately, on a handle that has not
    // set a busy timeout yet. That was the open's own order before.
    store.open().close();
    const raw = store.openRaw();
    const lock = lockStore(store.dbFile, { exclusive: true, onCleanup: store.onCleanup });

    const err = errorFrom(() => {
      raw.exec('PRAGMA journal_mode = WAL');
    });
    lock.release();

    expect(err).toBeDefined();
    expect(primaryCode(err)).toBe(SQLITE_BUSY);
  });

  it('waits out a hold shorter than busy_timeout and opens', () => {
    store.open().close();
    const lock = lockStore(store.dbFile, {
      exclusive: true,
      holdMs: 300,
      onCleanup: store.onCleanup,
    });

    let db: ReturnType<typeof openLocalDatabase> | null = null;
    let err: unknown;
    try {
      db = openLocalDatabase(store.dataDir);
    } catch (caught) {
      err = caught;
    }
    lock.release();

    expect(err).toBeUndefined();
    expect(db).not.toBeNull();
    db?.close();
  });

  it('still fails with SQLITE_BUSY once the hold outlasts busy_timeout', () => {
    // The wait has a limit, and what reaches the caller past it is the SQLite
    // code a hook can report rather than a bare failure.
    store.open().close();
    const lock = lockStore(store.dbFile, { exclusive: true, onCleanup: store.onCleanup });

    const err = errorFrom(() => openLocalDatabase(store.dataDir));
    lock.release();

    expect(err).toBeDefined();
    expect(primaryCode(err)).toBe(SQLITE_BUSY);
  });
});
