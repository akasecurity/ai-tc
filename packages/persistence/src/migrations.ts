import type { DatabaseSync, StatementSync } from 'node:sqlite';

import type { EventKind, EventMetadata, SourceTool } from '@akasecurity/schema';
import { SQLITE_MIGRATIONS, toCaptureAttributes } from '@akasecurity/schema';

import {
  columnNames,
  evidenceExists,
  type EvidenceObject,
  evidenceObjects,
  indexColumns,
  indexExists,
  schemaObjectExists,
} from './db/migrations/introspection.ts';
import { inspectionDefinitionId, sourceProjectId } from './ids.ts';
import { isBusy, waitBriefly } from './internal/busy-timeout.ts';
import { bindParams } from './internal/rows.ts';
import { backupPath, reapStalePartials, snapshotStore } from './internal/snapshot.ts';
import { withTransaction } from './internal/transactions.ts';
import { akaWarn } from './internal/warn.ts';
import { COUNTED_EVENT_TYPES } from './repositories/history-sync.ts';
import { syncFailureRejectCondition } from './sync-failure.ts';

/** What a caller can vary about one migration pass. */
export interface ApplyMigrationsOptions {
  /**
   * Tags to leave unapplied on this pass. The store opener passes the deferred
   * set here on a default open; a caller that omits it applies every migration,
   * which is what these tests and any direct caller get.
   */
  skipTags?: ReadonlySet<string> | undefined;
  /**
   * Go on when another connection holds the write lock past the busy timeout and
   * the schema needs nothing written. The pass then answers `true` and leaves its
   * remaining work to a later open. See `OpenLocalDatabaseOptions.readWhileLocked`.
   */
  readWhileLocked?: boolean | undefined;
}

// --- migration-DDL introspection --------------------------------------------
// drizzle's generated SQLite DDL is rigidly formatted — backtick-quoted
// identifiers, one statement per `--> statement-breakpoint` — which is what
// makes the light parsing below safe.

function describeObject(object: EvidenceObject): string {
  return object.kind === 'column'
    ? `column ${object.table}.${object.name}`
    : `table ${object.name}`;
}

function splitStatements(sql: string): string[] {
  return sql
    .split(/-->\s*statement-breakpoint/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

// The index a statement creates, or undefined for non-index statements.
// Leading SQL line comments are stripped first: hand-written custom migrations
// (e.g. 0009's expression index) open with a rationale block, and an index
// CREATE hidden behind comments would otherwise be misclassified as a
// non-index statement — replaying it on an adopted store instead of skipping.
function createdIndexName(statement: string): string | undefined {
  const body = statement.replace(/^(?:\s*--[^\n]*\n?)+/, '').trimStart();
  return /^CREATE (?:UNIQUE )?INDEX (?:IF NOT EXISTS )?`([^`]+)`/.exec(body)?.[1];
}

// Apply the canonical migrations the store hasn't yet, tracking applied
// migrations BY DRIZZLE JOURNAL TAG in the plugin-local `migration_ledger` table
// (no Drizzle ledger involved — the plugin owns migrations via node:sqlite;
// like `scan_ledger`, the ledger stays OUT of the canonical schema, which is
// drift-guarded against @akasecurity/schema). Then layer the plugin-local
// `synced_at` column, kept out of the canonical schema for the same reason.
//
// Tags, not a position count: state used to be "applied count" in
// PRAGMA user_version, which corrupted a store whose migration history was
// RENUMBERED — a feature branch shipped the shares tables as index 0002, then
// main landed the exceptions migration at 0002 and renumbered shares to 0003.
// That store's count said 3, so the applier replayed shares (throwing "table
// already exists") and never applied exceptions, silently under fail-open. Tags
// are stable across renumbering, so the ledger can't be fooled that way.
//
// An unledgered migration is reconciled by probing the tables/columns it
// creates: all present → adopt the tag without executing (backfilling any of
// its indexes the store lost); none present → genuinely pending, execute; SOME
// present → the schema has diverged from the migration history in a way we
// can't repair, so fail loudly instead of replaying or skipping. user_version
// is still stamped (write-only) so downgrading to an older count-based build
// stays a no-op.
//
// The legacy-drop migration (below) is excluded from that generic loop
// entirely and applied through its own conditional path further down —
// dropping `events`/`findings` is safe only once the batched history backfill
// has fully drained both, which the loop's evidence-based adoption has no way
// to express (a DROP TABLE/CREATE VIEW migration leaves no ADDed column or
// CREATEd table for evidenceObjects to see).
const LEGACY_DROP_MIGRATION_TAG = '0014_drop_legacy_events_findings';

export function applyMigrations(
  db: DatabaseSync,
  file?: string,
  options: ApplyMigrationsOptions = {},
): boolean {
  const legacyCount = (db.prepare('PRAGMA user_version').get() as { user_version: number })
    .user_version;
  db.exec(
    'CREATE TABLE IF NOT EXISTS migration_ledger (tag TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)',
  );
  const applied = new Set(
    (db.prepare('SELECT tag FROM migration_ledger').all() as { tag: string }[]).map((r) => r.tag),
  );
  const preLedgerStore = applied.size === 0 && legacyCount > 0;
  // OR IGNORE: two concurrent hook processes may race to reconcile the same tag.
  const record = db.prepare(
    'INSERT OR IGNORE INTO migration_ledger (tag, applied_at) VALUES (?, ?)',
  );

  for (const [index, migration] of SQLITE_MIGRATIONS.entries()) {
    if (applied.has(migration.tag)) continue;
    if (options.skipTags?.has(migration.tag) === true) continue;
    // Handled after the backfill below, once (and only once) it reports both
    // legacy tables fully drained — see applyLegacyDropMigration.
    if (migration.tag === LEGACY_DROP_MIGRATION_TAG) continue;
    const evidence = evidenceObjects(migration.sql);
    const present = evidence.filter((o) => evidenceExists(db, o));

    if (present.length > 0 && present.length < evidence.length) {
      const missing = evidence.filter((o) => !present.includes(o));
      const message =
        `sqlite migration ${migration.tag} has no ledger row, but the store ` +
        `already has ${present.map(describeObject).join(', ')} while missing ` +
        `${missing.map(describeObject).join(', ')} — the schema diverged from the ` +
        `migration history; refusing to replay or skip.`;
      // The plugin's hook path swallows this throw fail-open, so "loudly" must
      // not depend on it propagating — write stderr first (the same channel as
      // the foreign-lineage reset in openLocalDatabase) so a plugin session
      // still shows WHY the store stopped persisting.
      akaWarn(message);
      throw new Error(`[aka] ${message}`);
    }

    // Already applied: every table/column this migration creates exists, so it
    // ran before the ledger did (under this or another position) — adopt the
    // tag, a replay would throw "already exists". For a migration with nothing
    // probeable (index- or data-only), the old position counter of a count-only
    // store is the only signal left, so trust it over replaying.
    const alreadyApplied =
      evidence.length > 0
        ? present.length === evidence.length
        : preLedgerStore && index < legacyCount;

    // drizzle emits table-recreates wrapped in PRAGMA foreign_keys=OFF/ON —
    // but PRAGMA foreign_keys is a silent NO-OP inside a transaction, so run
    // inside our BEGIN IMMEDIATE the recreate executes fully FK-enforced. The
    // 0005 recreate happens to be FK-safe (a child-only table), but a future
    // recreate of a REFERENCED table (inventory_asset, inventory) would blow
    // up mid-migration. Honor the envelope by hoisting: FKs off BEFORE the
    // transaction, verified (foreign_key_check) before commit, restored after.
    const wantsFkOff = /PRAGMA foreign_keys\s*=\s*OFF/i.test(migration.sql);

    // Non-index statements run only when the migration is genuinely pending.
    // Index statements run whenever the index is missing (backfilling an adopted
    // migration's lost index) and never when it exists (a divergent store may
    // have gained it out of band — recreating would throw). The existence check
    // happens AT EXECUTION TIME, statement by statement — not as an up-front
    // filter — because a drizzle table-recreate (CREATE __new / DROP old /
    // RENAME) drops the old table's indexes mid-migration: pre-filtering would
    // see the index present, skip its CREATE, and leave the rebuilt table
    // without its unique constraint (breaking every ON CONFLICT upsert on it).
    const statements = splitStatements(migration.sql);

    // IMMEDIATE takes the write lock up front (WAL + busy_timeout absorb a
    // concurrent opener), and the ledger row commits atomically with the DDL so
    // a crash can't strand a half-recorded migration.
    if (wantsFkOff) db.exec('PRAGMA foreign_keys = OFF');
    try {
      withTransaction(
        db,
        () => {
          for (const statement of statements) {
            const indexName = createdIndexName(statement);
            if (indexName === undefined) {
              if (alreadyApplied) continue;
            } else if (indexExists(db, indexName)) {
              continue;
            }
            db.exec(statement);
          }
          // With enforcement suspended, prove the migration left referential
          // integrity intact before committing — the same check drizzle's own
          // runner performs around a recreate.
          if (wantsFkOff && !alreadyApplied) {
            const violations = db.prepare('PRAGMA foreign_key_check').all();
            if (violations.length > 0) {
              throw new Error(
                `[aka] sqlite migration ${migration.tag} left ${String(violations.length)} foreign-key violation(s); rolling back.`,
              );
            }
          }
          record.run(migration.tag, Date.now());
        },
        'IMMEDIATE',
      );
    } finally {
      if (wantsFkOff) db.exec('PRAGMA foreign_keys = ON');
    }
  }

  if (legacyCount < SQLITE_MIGRATIONS.length) {
    // PRAGMA can't be parameterized; the value is our own integer literal.
    db.exec(`PRAGMA user_version = ${String(SQLITE_MIGRATIONS.length)}`);
  }
  // `audit_events` carries the plugin-local `synced_at` bookkeeping column —
  // see ensureSyncedAtColumn. The legacy `events` table no longer exists once
  // the drop below has run (a VIEW never needs a column added to it — and
  // ALTER TABLE on one would throw), so there is no equivalent call for it.
  ensureSyncedAtColumn(db, 'audit_events');
  // The scope key each row was stamped with, as a column a scoped attachment's
  // reads can filter on — local-only forwarding state like the columns above,
  // installed the same way. See ensureScopeKeyColumn.
  ensureScopeKeyColumn(db);
  // The scoped capture read's index, over the column above, so it is installed
  // after it, and as a step of its own, outside ensureScopeKeyColumn, which
  // returns early on every store that already has the column. See
  // ensureScopeOwedIndex.
  ensureScopeOwedIndex(db);
  ensureScanLedgerTable(db);
  ensureHistorySyncTable(db);
  ensureBlockedDetectionsTable(db);
  ensureRuleProbeCacheTable(db);
  // SECURITY INVARIANT — belt-and-suspenders for the installed_packs write
  // gate. The 0006 migration's TRIGGER and gate-seed row are invisible to the
  // evidence probe above (evidenceObjects extracts only tables and ADDed
  // columns), so a store that acquired the gate table + recorded_by column out
  // of band — a drizzle-push-built dev store, or a future renumber — would
  // adopt the tag with the trigger NEVER created: ledger says migrated, gate
  // silently absent. Every other plugin-local object has an idempotent
  // installer for exactly this case; the one object that is a security control
  // must not be the exception. Runs unconditionally; no-op when present.
  const wentOnLocked = ensureWriteGateTrigger(db, options.readWhileLocked === true);
  // Belt-and-suspenders for the token-usage generated columns: the canonical
  // migration above adds them on fresh stores, but a store whose `user_version`
  // already counted past the meta migration (an early-adopter SQLite file) would
  // otherwise never gain them. Guarded by table_xinfo so it is a no-op when they
  // already exist.
  ensureTokenUsageColumns(db);
  // What follows rewrites or removes rows, and takes a copy of the store before it
  // drops tables. None of it starts without the lock.
  if (wentOnLocked) return true;
  reconcileSourceProjectIds(db);
  // Copies whatever the retired events/findings pair still holds onto the
  // generalized audit_events/inspection_definitions/inspection_findings trio —
  // see runLegacyHistoryBackfill. Batched and resumable, so it never turns one
  // open into an unbounded pass over a large pre-existing store. Skipped
  // entirely once the drop below has already run (the ledger carries its
  // tag): by then `events`/`findings` are compatibility VIEWS, and
  // copyLegacyEvents' bare `rowid` read has no such column on a view — a
  // harmless, fail-open no-op every open, but a pointless one.
  if (!applied.has(LEGACY_DROP_MIGRATION_TAG)) {
    const drained = runLegacyHistoryBackfill(db);
    // Dropping before every legacy row is copied would destroy user history,
    // so the drop is conditional on BOTH tables reporting fully drained this
    // same call — never "close enough". A store still mid-copy (or one whose
    // backfill call errored, which runLegacyHistoryBackfill reports as
    // not-drained) simply leaves this migration pending; the next open
    // resumes the copy and re-evaluates the drop from there.
    if (drained) applyLegacyDropMigration(db, file);
  }
  return false;
}

// What the legacy tables hold right now: whether the drop would destroy a row,
// and a MARK identifying the state that answer was read from.
//
// Migration 0014 drops two indexes and the `events`/`findings` tables and then
// creates views; an index carries no data and the views only add, so the rows in
// those two tables are exactly what the irreversible half can take. Both empty
// and the copy protects nothing — which is not a rare case but EVERY install:
// the earlier migrations build both tables empty on a store this same open
// created, the backfill drains them trivially, and the snapshot then wrote a
// byte-for-byte copy of a freshly-built schema, about half the bytes in a new
// data dir, on the first open of every new machine.
//
// The two come back TOGETHER because a decision and the state it was made
// against must not be separately re-read: `applyLegacyDropMigration` keeps the
// mark it decided on and compares it under the write lock, and two independent
// reads could disagree about what was seen.
//
// The mark pairs a COUNT with the highest rowid, per table. A count alone cannot
// see an insert that follows a delete; a max alone cannot see the same rowid
// reused. Neither table is WITHOUT ROWID, so both are always available.
//
// Read from the STORE, never from an argument: `applyLegacyDropMigration` gains
// no parameter for this, so nothing outside can talk the drop out of a backup it
// owes. The backfill COPIES rather than deletes, so a store that genuinely
// carries pre-cutover history still reads non-empty here.
//
// FAILS SAFE in one direction only. A table that cannot be read reports "at
// risk", because skipping a backup on the strength of a probe that never ran is
// the outcome the deferral exists to prevent. It marks as `unreadable` rather
// than as a sentinel that never matches, so an unreadable table compares EQUAL
// to itself and cannot wedge the drop for ever. (That path is unreachable from
// the product today: `runLegacyHistoryBackfill` prepares against both tables
// first and reports not-drained on a throw, so the drop is never attempted. It
// is kept because the guarantee should not rest on that ordering.)
interface LegacyTableState {
  /** Whether either legacy table holds a row the drop would destroy. */
  readonly holdsRows: boolean;
  /** Identifies the state above, for comparison under the write lock. */
  readonly mark: string;
}

function readLegacyTables(db: DatabaseSync): LegacyTableState {
  let holdsRows = false;
  const marks: string[] = [];
  for (const table of ['events', 'findings'] as const) {
    try {
      const row = db
        .prepare(`SELECT count(*) AS n, ifnull(max(rowid), -1) AS hi FROM ${table}`)
        .get() as { n: number; hi: number } | undefined;
      // An aggregate always returns exactly one row, so `undefined` is a store
      // shape nothing here understands — treated as unreadable, not as empty.
      if (row === undefined) {
        holdsRows = true;
        marks.push(`${table}:unreadable`);
        continue;
      }
      if (row.n > 0) holdsRows = true;
      marks.push(`${table}:${String(row.n)}:${String(row.hi)}`);
    } catch {
      holdsRows = true;
      marks.push(`${table}:unreadable`);
    }
  }
  return { holdsRows, mark: marks.join('|') };
}

/** Whether dropping the legacy tables would destroy a row. */
export function legacyDropWouldDestroyRows(db: DatabaseSync): boolean {
  return readLegacyTables(db).holdsRows;
}

/** The mark half of the same read — see readLegacyTables. */
export function legacyRowMark(db: DatabaseSync): string {
  return readLegacyTables(db).mark;
}

// Runs the legacy-drop migration's own DDL (dropping `events`/`findings` and
// creating their compatibility views) and ledgers its tag — called ONLY once
// runLegacyHistoryBackfill has reported both legacy tables fully drained.
// Backs the live file up first, mirroring backupLegacyStore's shape in
// database.ts, whenever there is something for the backup to protect: a real
// path is known (a `:memory:` or path-less caller, i.e. tests, has nothing
// durable to protect) AND the drop would destroy rows (see
// legacyDropWouldDestroyRows — a store created by this same open has none). A
// failed backup defers the drop entirely rather than proceeding without one —
// history is never destroyed on a best-effort basis.
export function applyLegacyDropMigration(db: DatabaseSync, file: string | undefined): void {
  const migration = SQLITE_MIGRATIONS.find((m) => m.tag === LEGACY_DROP_MIGRATION_TAG);
  // Should not happen in a released build (schema and persistence version
  // together), but a missing migration must never crash an open.
  if (!migration) return;
  // Read ONCE, before the snapshot, and kept: this is both the backup decision
  // and the baseline the recheck under the write lock compares against. Reading
  // it before rather than after the copy is deliberate and conservative — a row
  // written during the copy is not in it, so it reads as a change and defers,
  // where reading afterwards would count that row as already captured.
  const before = file === undefined ? undefined : readLegacyTables(db);
  if (file !== undefined && before?.holdsRows === true) {
    try {
      backupBeforeLegacyDrop(db, file);
    } catch (error) {
      akaWarn(`legacy events/findings backup failed; deferring the drop: ${String(error)}`);
      return;
    }
  }
  // Fail-open, like runLegacyHistoryBackfill: after the backfill has fully
  // drained both tables the drop is always safe to retry on a later open, so a
  // failure here must NEVER propagate out of applyMigrations / openLocalDatabase
  // and crash the host session.
  try {
    withTransaction(
      db,
      () => {
        // In-transaction ledger recheck. The CLI, its spawned web-ui, and the
        // plugin all open the same store; two up-to-date binaries can both pass
        // the drained check and reach BEGIN IMMEDIATE. busy_timeout serializes
        // them: the winner drops the tables, creates the views, and commits the
        // 0014 tag; the loser then holds the write lock over the winner's
        // POST-DROP schema, where replaying DROP INDEX / DROP TABLE `events`
        // throws ("no such index" / "use DROP VIEW" — IF EXISTS does not save a
        // DROP TABLE against a view). Re-reading the committed ledger inside the
        // IMMEDIATE transaction sees the winner's row and no-ops the whole DDL.
        const alreadyDropped = db
          .prepare('SELECT 1 FROM migration_ledger WHERE tag = ?')
          .get(migration.tag);
        if (alreadyDropped) return;
        // The decision above was read BEFORE this lock, and the store is shared
        // with binaries that predate the cutover — copyLegacyEvents' own note is
        // that one can still write an `events` row after 0013 ran. Nothing else
        // can write while this lock is held, so comparing here is the point at
        // which the answer stops being able to go stale.
        //
        // It compares the MARK rather than re-asking whether rows exist, and
        // that is what makes one predicate cover both polarities. A store that
        // skipped the copy defers if a row appeared. A store that TOOK one
        // defers if a row appeared during the copy — the longer window of the
        // two, since `VACUUM INTO` over real history is seconds of wall clock,
        // and such a row is in neither the snapshot (which predates it) nor
        // `audit_events` (the backfill already ran), so the drop would destroy
        // it outright. Re-asking "does it hold rows" instead would defer every
        // populated store for ever, because the backfill copies without deleting
        // and they still read non-empty here.
        //
        // Deferring is always safe: the drop stays pending, and the next open
        // backfills whatever arrived and re-decides from there.
        if (before !== undefined && readLegacyTables(db).mark !== before.mark) {
          akaWarn(
            'legacy events/findings rows changed after the pre-drop snapshot decision; ' +
              'deferring the drop so the next open can copy them first.',
          );
          return;
        }
        for (const statement of splitStatements(migration.sql)) {
          db.exec(statement);
        }
        db.prepare('INSERT OR IGNORE INTO migration_ledger (tag, applied_at) VALUES (?, ?)').run(
          migration.tag,
          Date.now(),
        );
      },
      'IMMEDIATE',
    );
  } catch (error) {
    akaWarn(`legacy events/findings drop failed; deferring: ${String(error)}`);
  }
}

// Snapshots the live store aside immediately before the irreversible
// legacy-table drop, while it stays open and in place — see snapshotStore for
// why the copy goes through VACUUM INTO and is renamed out of a `.bak.partial`
// staging directory into place. A failure still throws and is caught by the
// caller, which defers the drop.
export function backupBeforeLegacyDrop(db: DatabaseSync, file: string): string {
  // Clear any `.bak.partial` staging area a prior open left behind (and the bare
  // `.partial` file an older version wrote) before staging a new copy.
  reapStalePartials(file);
  const backup = backupPath(file, 'pre-drop');
  snapshotStore(db, backup);
  return backup;
}

// SQLite generated-column DDL for the six token-usage facets: the four counts are
// integer, model/provider are text, all VIRTUAL via json_extract.
//
// CANONICAL SOURCE is the `0001_adorable_marten_broadcloak` migration in
// `@akasecurity/schema` (packages/schema/src/drizzle/sqlite-ddl.ts), itself generated from
// the local-store drizzle column defs in `packages/schema/src/drizzle/local/sqlite.ts`. This
// list is an INTENTIONAL re-hardcoding, not a careless copy: `@akasecurity/persistence` is
// forbidden from importing `@akasecurity/schema`'s drizzle layer (boundary rule — it may
// only touch the Zod/DDL re-exports, never the drizzle internals), so we cannot
// share the column objects directly. Any column added/removed/renamed in that
// migration MUST be mirrored here. `migrations.test.ts` guards the column-NAME set
// against drift so a mismatch fails loudly instead of silently skipping a facet.
export const TOKEN_USAGE_COLUMNS: readonly { name: string; ddl: string }[] = [
  {
    name: 'input_tokens',
    ddl: "ALTER TABLE audit_events ADD COLUMN input_tokens integer GENERATED ALWAYS AS (json_extract(attributes, '$.input_tokens')) VIRTUAL",
  },
  {
    name: 'output_tokens',
    ddl: "ALTER TABLE audit_events ADD COLUMN output_tokens integer GENERATED ALWAYS AS (json_extract(attributes, '$.output_tokens')) VIRTUAL",
  },
  {
    name: 'cache_creation_input_tokens',
    ddl: "ALTER TABLE audit_events ADD COLUMN cache_creation_input_tokens integer GENERATED ALWAYS AS (json_extract(attributes, '$.cache_creation_input_tokens')) VIRTUAL",
  },
  {
    name: 'cache_read_input_tokens',
    ddl: "ALTER TABLE audit_events ADD COLUMN cache_read_input_tokens integer GENERATED ALWAYS AS (json_extract(attributes, '$.cache_read_input_tokens')) VIRTUAL",
  },
  {
    name: 'model',
    ddl: "ALTER TABLE audit_events ADD COLUMN model text GENERATED ALWAYS AS (json_extract(attributes, '$.model')) VIRTUAL",
  },
  {
    name: 'provider',
    ddl: "ALTER TABLE audit_events ADD COLUMN provider text GENERATED ALWAYS AS (json_extract(attributes, '$.provider')) VIRTUAL",
  },
];

// In-place backfill of the token-usage generated columns for existing
// `audit_events` stores. SQLite permits ADD COLUMN for VIRTUAL generated columns
// (unlike STORED). CRITICAL: on a fresh store the canonical migration already
// created these columns, so a blind ADD would error — the guard makes each ADD a
// no-op when the column is present. We probe with PRAGMA table_xinfo, NOT
// table_info: table_info omits generated columns, so it would never see these and
// the ADD would fail with "duplicate column name". Idempotent, like
// ensureSyncedAtColumn. Also probes the TABLE itself first: columnNames()
// returns an empty list for a table that doesn't exist, so a column-only guard
// would misread an absent `audit_events` as "no columns yet" and still run
// every ALTER TABLE below — this guards the same failure shape as
// ensureSyncedAtColumn even though `audit_events` (unlike the legacy
// `events`/`findings` pair) is never itself dropped.
function ensureTokenUsageColumns(db: DatabaseSync): void {
  if (!schemaObjectExists(db, 'table', 'audit_events')) return;
  const existing = new Set(columnNames(db, 'audit_events', { includeGenerated: true }));
  for (const column of TOKEN_USAGE_COLUMNS) {
    if (!existing.has(column.name)) {
      db.exec(column.ddl);
    }
  }
}

// Heal orphaned duplicate `source_project` rows left by an id-derivation change:
// a legacy store derived the id from [tenantId, 'source_project', url] with a
// per-store RANDOM tenantId, the tenant-free store from ['source_project', url] —
// so the same repo url hashes to two different ids across plugin versions, and
// with no unique index on `url` the upsert (keyed on id) never reconciles the old
// row, which then renders as a duplicate project in the Inventory list. The legacy
// id is unrecoverable (the random tenantId is gone with the legacy store), so a
// legacy row is detected as `id != sourceProjectId(url)` and folded into the
// canonical row: every reference is repointed first (foreign_keys is ON, so order
// matters), the observation window is widened (older first_seen, newer last_seen),
// and the legacy row is deleted. Sample projects (the retired demo dataset in
// historical stores; also the test fixtures) are deliberately keyed
// `sample:project:<slug>` and must NOT be re-keyed — the `sample:` prefix is
// excluded (sample-purge.ts deletes those rows instead).
//
// Runs on EVERY open rather than once via the migration ledger: an older plugin
// bundle sharing the store may keep re-inserting legacy rows, and the pass is a
// cheap no-op (one small SELECT) when none exist. Fail-open in full: the duplicate
// is cosmetic, so ANY failure — the initial scan included — is logged and swallowed
// and never blocks the store from opening; a failure mid-fold also rolls back.
export function reconcileSourceProjectIds(db: DatabaseSync): void {
  try {
    // last_seen DESC so that when several legacy rows share a url and no canonical
    // row exists yet, the newest sighting is folded first and thus wins the
    // name/attributes tie-break deterministically (see the fold upsert below).
    const rows = db
      .prepare(
        `SELECT id, url, name, attributes, first_seen AS firstSeen, last_seen AS lastSeen
         FROM source_project
         WHERE url IS NOT NULL AND id NOT LIKE 'sample:%'
         ORDER BY last_seen DESC, id`,
      )
      .all() as {
      id: string;
      url: string;
      name: string | null;
      attributes: string;
      firstSeen: number;
      lastSeen: number;
    }[];
    // Pair each row with its canonical id ONCE, then keep only the drifted ones.
    const legacy = rows
      .map((row) => ({ row, canonicalId: sourceProjectId(row.url) }))
      .filter(({ row, canonicalId }) => row.id !== canonicalId);
    if (legacy.length === 0) return;

    // Prepared once, run per legacy row.
    const foldProject = db.prepare(
      `INSERT INTO source_project (id, url, name, attributes, first_seen, last_seen)
         VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         first_seen = min(first_seen, excluded.first_seen),
         last_seen = max(last_seen, excluded.last_seen)`,
    );
    const repointAudit = db.prepare(
      'UPDATE audit_events SET source_project_id = ? WHERE source_project_id = ?',
    );
    const repointCallSite = db.prepare(
      'UPDATE share_call_site SET project_id = ? WHERE project_id = ?',
    );
    // project_file / file_access_override are UNIQUE(project_id, path): a path
    // recorded under BOTH ids collides on repoint, so drop the legacy copy in
    // favor of the canonical one first. Statements prepared once per table.
    const pathTables = (['project_file', 'file_access_override'] as const).map((table) => ({
      dropCollisions: db.prepare(
        `DELETE FROM ${table} WHERE project_id = ?
           AND path IN (SELECT path FROM ${table} WHERE project_id = ?)`,
      ),
      repoint: db.prepare(`UPDATE ${table} SET project_id = ? WHERE project_id = ?`),
    }));
    const deleteLegacy = db.prepare('DELETE FROM source_project WHERE id = ?');

    withTransaction(
      db,
      () => {
        for (const { row, canonicalId } of legacy) {
          // The FIRST writer for this url keeps name/attributes; every later fold
          // only widens the observation window (min first_seen, max last_seen). A
          // real canonical row, if one exists, is that first writer and so keeps its
          // name/attributes — the same Type-1 overwrite-to-latest the upsert uses
          // (the canonical row is the current plugin's write). With no canonical row
          // and several legacy rows, the last_seen-DESC ordering makes the newest
          // sighting the first writer, so the winner is deterministic.
          foldProject.run(
            canonicalId,
            row.url,
            row.name,
            row.attributes,
            row.firstSeen,
            row.lastSeen,
          );
          repointAudit.run(canonicalId, row.id);
          for (const { dropCollisions, repoint } of pathTables) {
            dropCollisions.run(row.id, canonicalId);
            repoint.run(canonicalId, row.id);
          }
          repointCallSite.run(canonicalId, row.id);
          deleteLegacy.run(row.id);
        }
      },
      'IMMEDIATE',
    );
  } catch (error) {
    // Same channel as the applier's loud paths — visible in a plugin session even
    // though the failure is swallowed.
    akaWarn(`source_project id reconcile failed: ${String(error)}`);
  }
}

// --- legacy history backfill -------------------------------------------------
// Copies whatever the retired `events`/`findings` pair still holds onto the
// generalized `audit_events`/`inspection_definitions`/`inspection_findings`
// trio recordCapture now writes. The legacy tables are frozen (recordCapture
// no longer writes them), so this is a one-time drain, not an ongoing sync —
// but the store it drains can already be large, so the drain itself is
// batched and rowid-watermarked (`legacy_copy_watermark`, added by migration
// 0013) rather than a single pass: copying a large store's entire history in
// one transaction on the hook path — a hard 10s timeout, `busy_timeout` of
// only 2000ms — would be a zero-progress kill-and-retry loop. Each call here
// instead moves at most LEGACY_BACKFILL_MAX_ROWS_PER_CALL rows per table,
// committing every LEGACY_BACKFILL_BATCH_SIZE rows, so a crash or a slow disk
// mid-copy loses at most one uncommitted batch — the next open resumes from
// the watermark instead of restarting. A store already fully drained costs one
// cheap rowid-range probe per table on every open.

// Rows committed per transaction: small enough that one commit is cheap even
// under the hook's timeout, large enough that a modest local store finishes in
// a handful of opens. Exported so migrations.test.ts can size a fixture that
// exercises resumption without guessing at (or duplicating) the real cap.
export const LEGACY_BACKFILL_BATCH_SIZE = 200;

// Row budget per legacy table, per call: bounds one open's worth of work to a
// small constant regardless of how much history the store holds.
export const LEGACY_BACKFILL_MAX_ROWS_PER_CALL = 1000;

function getLegacyCopyWatermark(db: DatabaseSync, source: 'events' | 'findings'): number {
  const row = db
    .prepare('SELECT last_rowid AS lastRowid FROM legacy_copy_watermark WHERE source = ?')
    .get(source) as { lastRowid: number } | undefined;
  return row?.lastRowid ?? 0;
}

function setLegacyCopyWatermark(
  db: DatabaseSync,
  source: 'events' | 'findings',
  lastRowid: number,
): void {
  db.prepare(
    `INSERT INTO legacy_copy_watermark (source, last_rowid) VALUES (?, ?)
     ON CONFLICT(source) DO UPDATE SET last_rowid = excluded.last_rowid`,
  ).run(source, lastRowid);
}

// Shared batched-drain loop for the two legacy copies: reads the source's
// watermark, then repeatedly pages `selectStmt` (rowid > watermark, LIMIT
// LEGACY_BACKFILL_BATCH_SIZE) and hands each page to `handleRows` inside a single
// IMMEDIATE transaction that also advances + persists the watermark — so the row
// writes and the watermark advance commit atomically and a crash mid-backfill
// resumes at the last committed page. Returns true once the source is fully
// caught up (an empty page, or a short final page this call); false when it
// stopped at LEGACY_BACKFILL_MAX_ROWS_PER_CALL with rows still pending.
// `Row` is inferred from each caller's `handleRows` callback so both copies keep
// their own precise row shape without casting; the loop itself only ever touches
// `rowid`.
// eslint-disable-next-line @typescript-eslint/no-unnecessary-type-parameters
function drainLegacyTable<Row extends { rowid: number }>(
  db: DatabaseSync,
  source: 'events' | 'findings',
  selectStmt: StatementSync,
  handleRows: (rows: Row[]) => void,
): boolean {
  let watermark = getLegacyCopyWatermark(db, source);
  let processed = 0;
  while (processed < LEGACY_BACKFILL_MAX_ROWS_PER_CALL) {
    const rows = selectStmt.all(watermark, LEGACY_BACKFILL_BATCH_SIZE) as Row[];
    if (rows.length === 0) return true;

    withTransaction(
      db,
      () => {
        handleRows(rows);
        watermark = rows[rows.length - 1]?.rowid ?? watermark;
        setLegacyCopyWatermark(db, source, watermark);
      },
      'IMMEDIATE',
    );
    processed += rows.length;
    if (rows.length < LEGACY_BACKFILL_BATCH_SIZE) return true;
  }
  return false;
}

// A legacy `events.metadata` blob is either NULL or JSON matching EventMetadata
// (camelCase keys) — see toEventRow. A row a pre-validation build once wrote
// could in principle hold malformed JSON; failing to parse it must not cost
// the row its place in history, so this degrades to "no metadata" rather than
// throwing (the event's own content/timestamps/ids still copy either way).
function parseLegacyEventMetadata(raw: string | null): EventMetadata | undefined {
  if (raw === null) return undefined;
  try {
    return JSON.parse(raw) as EventMetadata;
  } catch {
    return undefined;
  }
}

// The audit_events `attributes` bag for one legacy `events` row, reusing the
// exact capture-path mapping recordCapture writes new rows with (toCaptureAttributes)
// so a migrated row and a freshly-captured one carry the same shape.
function toLegacyAuditAttributesJson(row: {
  id: string;
  sourceTool: string;
  kind: string;
  occurredAt: number;
  contentHash: string;
  content: string;
  metadata: EventMetadata | undefined;
}): string {
  return JSON.stringify(
    toCaptureAttributes({
      id: row.id,
      sourceTool: row.sourceTool as SourceTool,
      kind: row.kind as EventKind,
      occurredAt: new Date(row.occurredAt).toISOString(),
      contentHash: row.contentHash,
      content: row.content,
      metadata: row.metadata,
    }),
  );
}

// Copies legacy `events` rows into `audit_events`, oldest-rowid-first, up to
// LEGACY_BACKFILL_MAX_ROWS_PER_CALL rows this call, committing every
// LEGACY_BACKFILL_BATCH_SIZE rows. Legacy ids are kept, so INSERT OR IGNORE
// keyed on `id` makes re-copying an already-migrated row a no-op. `sessionId`
// becomes both `parent_id` and `root_session_id` (mirroring recordCapture); its
// root row is stubbed on demand first (see stubRootStmt below) so the self-FK
// always resolves even for a session written after migration 0013 ran. Returns
// true once every legacy `events` row up to this call's view of the table has
// been copied — the signal `copyLegacyFindings` uses before it starts, so a
// finding's `audit_event_id` is never inserted ahead of the row it references.
function copyLegacyEvents(db: DatabaseSync): boolean {
  const selectStmt = db.prepare(
    `SELECT rowid AS rowid, id, source_tool AS sourceTool, kind, occurred_at AS occurredAt,
            content_hash AS contentHash, content, metadata
     FROM events WHERE rowid > ? ORDER BY rowid LIMIT ?`,
  );
  const insertStmt = db.prepare(
    `INSERT OR IGNORE INTO audit_events
       (id, parent_id, root_session_id, event_type, started_at, content, content_hash, attributes)
     VALUES (:id, :parentId, :rootSessionId, :eventType, :startedAt, :content, :contentHash, :attributes)`,
  );
  // On-demand session-root stub. Migration 0013 synthesized a root for every
  // legacy sessionId that existed WHEN IT RAN, but under version skew a
  // pre-cutover binary can write a NEW-session `events` row AFTER 0013
  // (ledgered, never re-run) and before the drop completes. INSERT OR IGNORE
  // does NOT suppress a foreign-key violation, so copying that row without its
  // root row present would throw, roll back the whole batch INCLUDING its
  // watermark advance, and — since runLegacyHistoryBackfill swallows the throw
  // and rows are ordered by rowid — wedge the drain on that same batch forever.
  // Stub the root first (first-write-wins on the id PK, harmless once 0013 or a
  // real SessionStart planted it) so the copy always makes forward progress.
  // The runtime equivalent of this stub is auditEvents.ensureSessionRoot.
  const stubRootStmt = db.prepare(
    `INSERT OR IGNORE INTO audit_events (id, event_type, started_at) VALUES (?, 'session', ?)`,
  );

  return drainLegacyTable(
    db,
    'events',
    selectStmt,
    (
      rows: {
        rowid: number;
        id: string;
        sourceTool: string;
        kind: string;
        occurredAt: number;
        contentHash: string;
        content: string;
        metadata: string | null;
      }[],
    ) => {
      for (const row of rows) {
        const metadata = parseLegacyEventMetadata(row.metadata);
        const sessionId = metadata?.sessionId ?? null;
        if (sessionId !== null) stubRootStmt.run(sessionId, row.occurredAt);
        insertStmt.run(
          bindParams({
            id: row.id,
            parentId: sessionId,
            rootSessionId: sessionId,
            eventType: row.kind,
            startedAt: row.occurredAt,
            content: row.content,
            contentHash: row.contentHash,
            attributes: toLegacyAuditAttributesJson({ ...row, metadata }),
          }),
        );
      }
    },
  );
}

// Copies legacy `findings` rows into `inspection_findings`, oldest-rowid-first,
// up to LEGACY_BACKFILL_MAX_ROWS_PER_CALL rows this call, committing every
// LEGACY_BACKFILL_BATCH_SIZE rows. The legacy table has no
// `inspection_definitions` row to point at — it carried `rule_id` plus a
// per-row `category`/`severity` inline — so this synthesizes ONE definition
// per DISTINCT (rule_id, category, severity) tuple seen (never one per
// rule_id: the same rule legitimately holds rows with different severities
// across pack updates, and collapsing them would silently relabel history).
// `version` is `unmigrated/<category>/<severity>`, distinct per tuple so the
// content-addressed definition id (sha256 of rule_id + version, minted the
// same way inspectionDefinitionId always is) never collides across tuples.
//
// The insert upserts on `finding_key`, not just `id`: post-cutover capture can
// already have written the SAME deterministic finding_key under a fresh
// (never-reused) id, so a plain insert would collide on the unique index —
// this reconciles the two rows' first_detected_at down to the EARLIEST of the
// two instead, tolerating either side being NULL.
//
// Returns true once every legacy `findings` row up to this call's view of the
// table has been copied — mirrors copyLegacyEvents' return, and is what tells
// applyMigrations the legacy tables are fully drained and safe to drop.
function copyLegacyFindings(db: DatabaseSync): boolean {
  const selectStmt = db.prepare(
    `SELECT rowid AS rowid, id, event_id AS eventId, rule_id AS ruleId, category, severity,
            span_start AS spanStart, span_end AS spanEnd, masked_match AS maskedMatch,
            action_taken AS actionTaken, confidence, finding_key AS findingKey,
            first_detected_at AS firstDetectedAt
     FROM findings WHERE rowid > ? ORDER BY rowid LIMIT ?`,
  );
  const definitionStmt = db.prepare(
    `INSERT OR IGNORE INTO inspection_definitions
       (id, rule_id, name, category, severity, definition, version)
     VALUES (:id, :ruleId, :name, :category, :severity, :definition, :version)`,
  );
  const findingStmt = db.prepare(
    `INSERT INTO inspection_findings
       (id, audit_event_id, inspection_definition_id, classified_data_id,
        span_start, span_end, masked_match, action_taken, confidence,
        finding_key, first_detected_at)
     VALUES
       (:id, :auditEventId, :inspectionDefinitionId, NULL,
        :spanStart, :spanEnd, :maskedMatch, :actionTaken, :confidence,
        :findingKey, :firstDetectedAt)
     ON CONFLICT(id) DO NOTHING
     ON CONFLICT (finding_key) DO UPDATE SET
       first_detected_at = CASE
         WHEN first_detected_at IS NULL THEN excluded.first_detected_at
         WHEN excluded.first_detected_at IS NULL THEN first_detected_at
         ELSE min(first_detected_at, excluded.first_detected_at)
       END`,
  );

  return drainLegacyTable(
    db,
    'findings',
    selectStmt,
    (
      rows: {
        rowid: number;
        id: string;
        eventId: string;
        ruleId: string;
        category: string;
        severity: string;
        spanStart: number;
        spanEnd: number;
        maskedMatch: string;
        actionTaken: string;
        confidence: number;
        findingKey: string | null;
        firstDetectedAt: number | null;
      }[],
    ) => {
      // Per-page (inside the transaction), so a definition minted for one page
      // is reused across that page's findings but never leaks its id map across
      // batches — matching the crash-safe commit cadence.
      const definitionIds = new Map<string, string>();
      for (const row of rows) {
        const tupleKey = JSON.stringify([row.ruleId, row.category, row.severity]);
        let definitionId = definitionIds.get(tupleKey);
        if (definitionId === undefined) {
          const version = `unmigrated/${row.category}/${row.severity}`;
          definitionId = inspectionDefinitionId(row.ruleId, version);
          definitionStmt.run(
            bindParams({
              id: definitionId,
              ruleId: row.ruleId,
              name: row.ruleId,
              category: row.category,
              severity: row.severity,
              definition: '',
              version,
            }),
          );
          definitionIds.set(tupleKey, definitionId);
        }
        findingStmt.run(
          bindParams({
            id: row.id,
            auditEventId: row.eventId,
            inspectionDefinitionId: definitionId,
            spanStart: row.spanStart,
            spanEnd: row.spanEnd,
            maskedMatch: row.maskedMatch,
            actionTaken: row.actionTaken,
            confidence: row.confidence,
            findingKey: row.findingKey,
            firstDetectedAt: row.firstDetectedAt,
          }),
        );
      }
    },
  );
}

// Fail-open entry point: any failure (a locked store, a malformed row that
// slips past the defenses above) is logged and swallowed, never blocking the
// open. Findings only start once events reports fully caught up, so a
// finding's audit_event_id is never inserted ahead of its parent row.
//
// Returns true when BOTH legacy tables are confirmed fully drained (nothing
// left for a resumed call to find) — the precondition applyMigrations gates
// the legacy-table drop on. Any failure, or either table not yet caught up,
// reports false: the drop must never run on a "close enough" copy.
export function runLegacyHistoryBackfill(db: DatabaseSync): boolean {
  try {
    const eventsCaughtUp = copyLegacyEvents(db);
    if (!eventsCaughtUp) return false;
    return copyLegacyFindings(db);
  } catch (error) {
    akaWarn(`legacy history backfill failed: ${String(error)}`);
    return false;
  }
}

// True when the open store belongs to a foreign, tenant-bearing lineage, which
// is incompatible with the tenant-free lineage this package migrates. Both track
// state as a bare PRAGMA user_version starting at tag 0000, so the applier alone
// can't tell them apart: such an `aka.db` (user_version already past this count)
// skips every migration, keeps its tenant-bearing schema, and then fails every
// write on `NOT NULL: events.tenant_id` — silently, because the plugin is
// fail-open. openLocalDatabase uses this to reset the store instead.
//
// A fresh/empty db (no `events` table yet) is NOT foreign — the normal migration
// path creates the tenant-free tables.
export function isForeignSqliteLineage(db: DatabaseSync): boolean {
  if (schemaObjectExists(db, 'table', 'tenants')) return true;
  return columnNames(db, 'events').includes('tenant_id');
}

// `synced_at` and `sync_claimed_at` are additive, plugin-local bookkeeping
// columns that existing stores already carry; installing them here (outside the
// append-only canonical migrations) keeps every store column-compatible
// regardless of which release created it. Guarded by table_info so it is applied exactly once per table,
// idempotently. Also probes the TABLE itself first: columnNames() returns an
// empty list for a table that doesn't exist, so a column-only guard would
// read that as "no columns yet" and still run the ALTER TABLE below — which
// is exactly how this bricked every migrated store when `events` became a
// compatibility VIEW (a bare ALTER TABLE on a view throws). schemaObjectExists
// probes sqlite_master's `type` directly, so a same-named view correctly
// reads as absent here rather than as a column-less table.
function ensureSyncedAtColumn(db: DatabaseSync, table: 'audit_events'): void {
  if (!schemaObjectExists(db, 'table', table)) return;
  const columns = columnNames(db, table);
  if (!columns.includes('synced_at')) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN synced_at integer`);
  }
  // `sync_claimed_at` is the same kind of column and arrives the same way: set
  // when a row is claimed for sending, cleared when it settles. It exists
  // because `synced_at` alone cannot say "being sent right now" — it holds NULL,
  // a delivery time, or the skip sentinel, and a fourth value in that column
  // would collide with the `> 0` and `= -1` predicates the ledger already reads.
  if (!columns.includes('sync_claimed_at')) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN sync_claimed_at integer`);
  }
  // Set on a CAPTURE row whose live forward did not confirm delivery, and read
  // by the outbox drain as the whole of "this row is owed".
  //
  // A positive marker rather than a time window, because owed-ness is a fact the
  // forward path HAS and a timestamp can only approximate. Inferring it from a
  // lower bound got both directions wrong at once: rows the previous attachment
  // left owed fell below a boundary a re-attach moved, and — far worse — the
  // whole DETACHED span sat above it, so a machine that ran three weeks
  // unattached would have shipped every prompt in them, with text, the moment it
  // re-attached. A capture recorded while detached never passes through the
  // attached gateway, so it is never marked, and the window it sits in stops
  // being something anyone has to reason about.
  //
  // NO BACKFILL HERE, and refusing one at THIS site is the decision rather than
  // an omission. A store upgrading from the window-based drain carries rows
  // that design considered owed and this migration cannot: nothing recorded
  // whether a forward was ever attempted for them, and the only column that
  // could seed one is `backlog_before` — seeding from it here would re-import
  // the DETACHED window, the precise leak the marker exists to close,
  // reintroduced by the migration that closes it.
  //
  // That is scoped to THIS SITE. `SqliteHistorySyncRepository.markCaptureBacklogOwed`
  // is the deliberate backfill: it runs once, outside any migration, at the
  // moment a human grants existing-history consent (`aka attach`'s
  // `askAboutHistory`), bounded to what is on disk at that instant rather than
  // to a boundary a later pass could widen. So a row left unmarked by this
  // migration is not permanently unreachable — it is reachable the next time
  // this machine attaches and its owner says yes, and the consent copy states
  // that before it happens. What stays true here is narrower than it once
  // was: a machine that upgrades this column WITHOUT ever attaching, or whose
  // owner declines, sends none of it, and `capturesPending` reads false for
  // exactly the rows nobody has yet been asked about.
  if (!columns.includes('outbox_owed')) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN outbox_owed integer`);
  }
  // Set beside `outbox_owed` by the live forward path only, so the drain can
  // deliver what the live path itself owes without the history-sync grant that
  // the consent and enroll seeds need. Rows marked before this column existed
  // stay behind the grant.
  if (!columns.includes('outbox_live')) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN outbox_live integer`);
  }
  // WHY a row that failed needs two more columns, and not a fourth value in
  // `synced_at`. That column is already tri-valued — NULL, a delivery time, the
  // skip sentinel — and three shipped predicates are pinned against it
  // (`> 0`, `<= 0`, `= -1`). A `-2` meaning "the deployment refused this" would
  // silently join the bucket `<= 0` already counts, so the store would hold the
  // distinction and no read could express it.
  //
  // `sync_failed_at` is when, `sync_failure` is why. The skip sentinel goes on
  // saying WHETHER a row is outstanding, which is what every existing predicate
  // asks it.
  if (!columns.includes('sync_failed_at')) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN sync_failed_at integer`);
  }
  if (!columns.includes('sync_failure')) {
    // The ALTER and the re-arm below are ONE unit. As separate autocommit
    // statements, a crash between them leaves the column present — so this
    // branch never runs again — with the re-arm never run, and the rows it
    // exists to free stay frozen for the life of the store with nothing left to
    // notice. withTransaction rather than a bare BEGIN: this runs inside
    // runMigrations, which may already hold one, and the helper opens a
    // savepoint instead of throwing when it does.
    withTransaction(
      db,
      () => {
        // PLAIN, and the closed set is enforced by the trigger below
        // instead. A CHECK can only arrive with the column, and an ADD COLUMN
        // carrying one makes SQLite scan the whole table to validate rows that
        // are all NULL — measured at 23 seconds on a real 6 GB store against
        // 0.1 ms without. This runs inside the call every hook makes to open the
        // store, under a ten-second host timeout, so that difference is not a
        // performance nicety: a migration that cannot finish inside the timeout
        // is killed, rolls back, and is retried by the next hook, for ever.
        db.exec(`ALTER TABLE ${table} ADD COLUMN sync_failure text`);
        // ONCE, on the upgrade that gives a skip somewhere to say why.
        //
        // Every `-1` on a store reaching this line was written by a build that
        // could not tell "this deployment refused the body" from "this machine
        // cannot express the row", and collapsed both into a sentinel nothing
        // re-arms. The 413 half of that is one deployment's body limit, so those
        // rows were never a fact about themselves — they were frozen by a
        // classification the store had no room to record.
        //
        // Re-offering them costs one retry each and is self-correcting: a row
        // that really is a local defect fails identically on the next pass and
        // lands back here as `payload_invalid`, carrying the reason it never
        // had. A row that was a 413 gets the chance the sentinel took from it.
        // Measured zero such rows on a real 313,644-row store, so the one-time
        // re-send this can provoke is bounded by a population that is empty or
        // negligible — but it is bounded by the CHECK's absence either way,
        // since this branch cannot run twice.
        //
        // SCOPED BY EVENT TYPE so it can be answered from the index. The bare
        // form is a full scan of the largest table in the store — 4.8 seconds
        // measured on that same 6 GB store, spent on the same blocking path as
        // the ALTER above. Leading the sync index with `event_type` means this
        // seeks instead. Scoping loses nothing: the sentinel is only ever
        // written to rows the drain's own reads returned, and those reads are
        // type-filtered to exactly these lanes.
        db.exec(
          `UPDATE ${table} SET synced_at = NULL
            WHERE synced_at = -1
              AND event_type IN (${COUNTED_EVENT_TYPES.map((t) => `'${t}'`).join(', ')})`,
        );
      },
      'IMMEDIATE',
    );
  }
  // The closed set, enforced where the column is actually written. A trigger
  // costs nothing to install at any table size, unlike the CHECK it replaces,
  // and refuses the same values — see syncFailureRejectCondition.
  //
  // ON UPDATE ONLY, and that is measured rather than assumed. Every writer of
  // this column is an UPDATE: the two that give up on a row, and the one that
  // closes the attached window. No insert path sets it at all. Guarding INSERT
  // as well would therefore refuse nothing that happens — and it is not free,
  // because a table carrying a trigger an INSERT could fire makes SQLite open a
  // statement journal for every insert: measured at 54 ms against 34 ms for
  // 40,000 rows, a 59% tax on the hottest write in the product. The UPDATE
  // guard alone measured 36 ms, inside the noise.
  db.exec(
    `CREATE TRIGGER IF NOT EXISTS aka_sync_failure_guard
       BEFORE UPDATE OF sync_failure ON ${table}
       WHEN ${syncFailureRejectCondition()}
       BEGIN SELECT RAISE(ABORT, 'sync_failure is not one of the recorded reasons'); END`,
  );
  // For the DELIVERY-STATE read specifically. That one aggregates over every row
  // of the tracked types on each call — a surface showing it re-runs it per
  // render — and `audit_events` is the table captures land in, the numerous
  // grain. With all four columns present the planner answers it from the index
  // alone (a covering index, no table access), which is what this exists for.
  //
  // The STRUCTURAL drain's reads are not the reason for it: they bound on
  // started_at directly after event_type, and `idx_audit_type_t` already puts
  // those two adjacent, so the planner prefers it and is right to. The CAPTURE
  // drain's read is not served by it either, and gets its own index below. Every
  // plan is pinned in the ledger's tests, because a column order that stops
  // working stops working silently.
  //
  // REBUILT, not `CREATE INDEX IF NOT EXISTS`, and the difference is the whole
  // reason this block is shaped this way. `IF NOT EXISTS` matches on the index's
  // name alone: against a store that already holds the four-column version it is a silent
  // no-op however many columns the statement names. Editing the column list in
  // place would therefore reach only stores that have never opened before —
  // every upgraded store would keep the narrow index, the delivery-state read
  // would stop being covered and fall back to scanning the table captures land
  // in, and no test building a fresh store could see it, because a fresh store
  // takes the CREATE path where the statement is the truth.
  //
  // And the obvious fix is the second trap: an unconditional DROP + CREATE in a
  // function that runs on EVERY database open rebuilds the index on every open.
  // Comparing against the columns actually present is what makes the rebuild
  // happen once, on the store that needs it, and never again.
  const syncIndexColumns = [
    'event_type',
    'synced_at',
    'sync_claimed_at',
    'started_at',
    // Appended LAST on purpose. The delivery-state read now projects it, so it
    // has to be in the index for the read to stay covered — but putting it
    // ahead of `started_at` would reorder the prefix the structural drain's
    // reads match on.
    'sync_failure',
    // `outbox_owed` is DELIBERATELY ABSENT, and it was measured both ways.
    //
    // The delivery-state read tests it — a capture's state depends on whether a
    // live forward marked it owed — so carrying it here makes that read covering
    // rather than a row fetch per row: 16 ms against 40 ms on a real 6 GB store.
    // But a sixth column changes what the planner charges for this index, and
    // with no ANALYZE statistics it plans from schema shape alone: measured, it
    // then stops choosing the per-session index for the token rollup and walks
    // every `llm_call` in the store through the event-type index instead. That
    // read grows with the store; this one does not.
    //
    // 40 ms on the largest store measured, once per render, is a cost worth
    // paying to leave every other read's plan where it was.
  ];
  const currentSyncIndex = indexColumns(db, 'idx_audit_events_sync');
  const syncIndexMatches =
    currentSyncIndex.length === syncIndexColumns.length &&
    currentSyncIndex.every((column, i) => column === syncIndexColumns[i]);
  if (!syncIndexMatches) {
    db.exec('DROP INDEX IF EXISTS idx_audit_events_sync');
    db.exec(
      `CREATE INDEX idx_audit_events_sync
         ON audit_events (${syncIndexColumns.join(', ')})`,
    );
  }
  // The CAPTURE drain's read, which has no lower bound to stop a walk.
  //
  // Its predicate is `outbox_owed = 1` plus the capture types, ordered by
  // started_at — and `outbox_owed` leads no other index, so without this the
  // "is anything owed?" probe (LIMIT 1, two call sites a pass) tests every
  // unsettled capture row in a table that has no retention policy. On the
  // machine this design is aimed at — one that ran detached and accumulated
  // capture rows — that is exactly the set that grows without bound.
  //
  // PARTIAL, so the writes that never touch the marker — nearly all of them — do
  // not maintain it at all. But the marker OUTLIVES delivery: settling a capture
  // writes `synced_at` and leaves `outbox_owed` set, and nothing clears it but a
  // change of deployment (`disownCapturesStmt`). So a delivered or skipped
  // capture keeps its entry here, under its new `synced_at`, for as long as the
  // row exists, and the WIDTH is every capture ever marked owed: the live
  // forward path's misses, one row at a time, and everything the bulk writers
  // marked — `markCaptureBacklogOwedStmt` (and its scoped form) everything on
  // disk as of one grant, the enroll re-seed `markScopeCapturesOwedStmt` every
  // unsent capture of a repository just enrolled. Reads stay right and stay
  // bounded, because the seek on `synced_at` steps past every settled entry; it
  // is the index that grows with delivered history, not what a read touches. It
  // still narrows the drain's candidates from every unsettled capture to the
  // owed ones. The scoped read's index, idx_audit_scope_owed, puts
  // `synced_at IS NULL` in its predicate for this reason.
  //
  // Its COLUMNS mirror idx_audit_events_sync deliberately, and that is what makes
  // the planner take it: with fewer, it prices the wider index higher and picks
  // that one instead, leaving this dead. The order by still costs a temp B-tree
  // — `event_type IN (…)` is several seeks, so no index of this shape answers it
  // — but what is seeked and sorted is then the outbox rather than every
  // unsettled capture in the store. Both facts are pinned in the ledger's plan
  // tests, because an index nothing chooses is write cost with no read benefit.
  db.exec(
    `CREATE INDEX IF NOT EXISTS idx_audit_outbox_owed
       ON audit_events (event_type, synced_at, sync_claimed_at, started_at) WHERE outbox_owed = 1`,
  );
  // The stale-claim sweep cannot use the index above: that one leads with
  // `event_type`, and the sweep's predicate never mentions it, so the planner
  // has nothing to seek on and falls back to `SCAN audit_events` — a full pass
  // over the most numerous table in the store, taken while holding the write
  // lock. This is the index it can seek.
  //
  // PARTIAL, and that is the whole point of it rather than a refinement. The
  // plan is the same either way — a plain index on the column also turns the
  // sweep into a SEARCH — so what separates them is size and write cost, and
  // there SQLite indexes NULL keys like any other: over 100k rows with the
  // column unset throughout, a plain index costs 213 pages and this one costs 1.
  // Claimed rows exist a batch at a time, so it stays that few entries wide
  // however large the store gets, and the writes that never touch the column —
  // which is nearly all of them — do not maintain it at all.
  //
  // Pinned in the ledger's tests for the same reason the index above is: the
  // predicate and the index have to keep agreeing, and nothing says so out loud
  // when they stop.
  db.exec(
    `CREATE INDEX IF NOT EXISTS idx_audit_claimed
       ON audit_events (sync_claimed_at) WHERE sync_claimed_at IS NOT NULL`,
  );
}

/**
 * The scope key an event was stamped with at capture, read out of its attribute
 * bag, as a column a scoped attachment's forwarding reads can filter on in SQL.
 *
 * WHY HERE AND NOT IN THE SCHEMA'S MIGRATIONS. The drizzle `audit_events` table
 * is type-pinned to BaseAuditEventRow, the row contract the hosted store
 * shares, so a column declared there becomes a column that store's table has to
 * grow too. This one is forwarding state that never leaves the machine —
 * exactly like `synced_at` and `outbox_owed` above — and it is installed the
 * same way: idempotently, on every open, outside the drizzle history. It is not
 * in the drizzle table, so a reader names it in raw SQL.
 *
 * VIRTUAL, like every attribute column on this table, so it stores nothing and
 * the ALTER is a schema edit at any table size. No CHECK and no NOT NULL: either
 * would make the ALTER validate every existing row on the hook's open path (the
 * 23 seconds measured above for a CHECK). One index reads it, built for the one
 * read a measured plan said needed it: idx_audit_scope_owed below, which is
 * partial on owed, unsettled captures and so holds the key of no other row.
 * SQLite refuses `DROP COLUMN scope_key` while idx_audit_scope_owed exists, so
 * a rebuild of the column must drop that index first.
 *
 * GUARDED WITH json_valid, which its siblings are not. json_extract throws
 * `malformed JSON` on a bag that is not JSON, and an unguarded expression
 * carries that throw into every statement that evaluates the column over the
 * damaged row. A read that filters on the column evaluates it for every
 * candidate row, so one such row would fail that read on every pass rather than
 * stay local. Guarded, it reads NULL: the row has no key, which no enrolled
 * scope can match, even when the damaged text still spells an enrolled key.
 * json_valid with no flags accepts strict JSON text only, so a bag json_extract
 * would read as JSON5 reads NULL here too; nothing in this tree writes JSON5.
 *
 * Such a row cannot be WRITTEN on today's table. SQLite computes every
 * generated column on INSERT and on any UPDATE, and the sibling json_extract
 * columns refuse a malformed bag there. What reaches this column damaged is a
 * bag already on disk when the column arrives — ADD COLUMN validates no
 * existing row — or one altered below SQLite. That is rare, and a read must
 * still not wedge on it.
 *
 * WHAT IT COSTS. The guard is one json_valid call per row the column is
 * evaluated for. On a read, a full scan filtering on the column over 200k
 * in-memory rows ran roughly 10% slower than the unguarded form (re-measures
 * ranged from about 3% to 21%). A write pays for the column too, guard included:
 * SQLite computes a VIRTUAL generated column on every INSERT and on every UPDATE
 * of a row, whichever columns the UPDATE names. Measured as this column against
 * none, on one arm64 machine, over 200k rows of a ~500-byte bag with INSERTs
 * batched 1,000 to a transaction: an INSERT was not measurably slower (the best
 * of five runs differed by under 3% either way, less than the spread between
 * runs), and an UPDATE of an unrelated column across every row was roughly
 * 5-10% slower, which is 0.1 to 0.6 microseconds a row against an insert cost of
 * 12 to 17 microseconds a row in the same runs. Re-measure before leaning on
 * either figure.
 */
export const SCOPE_KEY_COLUMN_DDL =
  "ALTER TABLE audit_events ADD COLUMN scope_key text GENERATED ALWAYS AS (CASE WHEN json_valid(attributes) THEN json_extract(attributes, '$.scope_key') END) VIRTUAL";

/**
 * Install `scope_key` if this store lacks it.
 *
 * Probed with table_xinfo, never table_info: table_info omits generated columns,
 * so a guard copied from ensureSyncedAtColumn would re-run the ALTER on every
 * open and fail on `duplicate column name`. Also probes the TABLE first, for the
 * reason ensureTokenUsageColumns gives.
 *
 * CHECKED TWICE, the second time under an IMMEDIATE transaction. Every store
 * that predates this column gains it on its first open after an upgrade, and a
 * session start opens the store from several processes at once: two that both
 * saw it absent would both ALTER, and the loser's `duplicate column name` would
 * fail that hook's whole open. The first check keeps the ordinary case — the
 * column already there — free of a write lock on every open; the second is the
 * one a concurrent opener cannot race, because it runs holding the lock the
 * winner's ALTER needed. withTransaction rather than a bare BEGIN, for the
 * reason the sync_failure ALTER above gives.
 */
export function ensureScopeKeyColumn(db: DatabaseSync): void {
  if (!schemaObjectExists(db, 'table', 'audit_events')) return;
  if (hasScopeKeyColumn(db)) return;
  withTransaction(
    db,
    () => {
      if (!hasScopeKeyColumn(db)) db.exec(SCOPE_KEY_COLUMN_DDL);
    },
    'IMMEDIATE',
  );
}

function hasScopeKeyColumn(db: DatabaseSync): boolean {
  return columnNames(db, 'audit_events', { includeGenerated: true }).includes('scope_key');
}

/**
 * The SCOPED capture read's index: owed, unsettled captures, by scope key.
 *
 * THE QUERY. `scopedCaptureRowsStmt` in the history-sync ledger, the read
 * behind `pendingCaptureRows(limit, before, scopeKeys)`. A scoped attachment's
 * drain runs it twice a pass with a limit of one, to ask whether anything in
 * scope is owed, and once for each capture batch it sends. Its WHERE is
 *
 *   synced_at IS NULL AND sync_claimed_at IS NULL AND outbox_owed = 1
 *   AND event_type IN (<the capture kinds>) AND started_at < :before
 *   AND scope_key IN (<the enrolled keys>)
 *
 * WITHOUT THIS INDEX the scope is a residual test on idx_audit_outbox_owed,
 * which carries no key. Every owed, unsettled capture is fetched and its key
 * computed from its attribute bag, which sits after the body, so a prompt
 * longer than a page costs a walk of its overflow chain; and the read sorts
 * what passes before its LIMIT applies, so nothing cuts the walk short:
 *
 *   SEARCH audit_events USING INDEX idx_audit_outbox_owed
 *     (event_type=? AND synced_at=? AND sync_claimed_at=? AND started_at<?)
 *   USE TEMP B-TREE FOR ORDER BY
 *
 * What makes that set large is captures owed OUTSIDE the scope, and nothing
 * settles those: a machine attachment marks captures of any repository, at its
 * consent grant (every unsettled capture on disk) and on each live forward that
 * fails to deliver; a scoped re-attach to the same deployment keeps those
 * markers; and unenrolling a repository leaves its captures owed.
 *
 * WITH IT the read seeks each enrolled key and touches only rows in scope:
 *
 *   SEARCH audit_events USING INDEX idx_audit_scope_owed
 *     (scope_key=? AND event_type=? AND started_at<?)
 *   USE TEMP B-TREE FOR ORDER BY
 *
 * The sort remains, since an IN over several keys cannot stream in
 * `started_at` order, but it sorts the scope's own backlog and nothing else.
 *
 * MEASURED with no ANALYZE, on Node 24.20.0 and SQLite 3.53.4. The probe
 * with nothing owed in scope, from `bench/history-sync-scope.bench.ts` (means),
 * without the index and then with it:
 *   - over 2,000 owed personal captures: 0.490 ms, then 0.017 ms;
 *   - over 20,000: 5.94 ms, then 0.018 ms;
 *   - over 20,000 with 4 KB prompts: 20.4 ms, then 0.018 ms.
 *
 * THE COLUMNS. `scope_key` leads, so each enrolled key is one seek.
 * `event_type` is a key column rather than a list in the predicate. SQLite
 * proves a partial index applies only when the read's own terms match its
 * predicate, and it does not reason about one IN list containing another, so a
 * predicate naming today's capture kinds would stop matching the read the day
 * the lane gains a kind; and `IF NOT EXISTS` matches the name alone, so every
 * upgraded store would keep that stale index. `started_at` makes the grace
 * bound a seek. `sync_claimed_at` is left out on purpose: claimed rows are at
 * most one batch, so the read tests it on the row, and a claim or a release
 * never touches this index.
 *
 * THE PREDICATE is two of the read's own AND-terms, word for word, and
 * `synced_at IS NULL` is the one that bounds it. Settling a capture leaves its
 * `outbox_owed` marker set (see idx_audit_outbox_owed in ensureSyncedAtColumn),
 * so on the marker alone this index would keep an entry for every capture ever
 * owed, and the read would walk the scope's delivered history. With it a
 * capture leaves the index when it is delivered or skipped, and the index stays
 * the size of the outbox, about 82 entries to a 4 KiB page.
 *
 * CHANGING IT. Installed by name with `IF NOT EXISTS`, which matches the name
 * alone, so an edit to this statement's columns or predicate made in place
 * reaches only fresh stores, and every upgraded store keeps the old index (the
 * trap idx_audit_events_sync's comment in ensureSyncedAtColumn describes). A
 * change takes a new index name, and the read's INDEXED BY with it, and leaves
 * this index in place. The plugin, the CLI and web-ui are installed separately
 * and share one store, so a build that predates the change keeps creating this
 * index by name and keeps naming it in its read, which only prepares against an
 * index whose predicate matches its WHERE. A compare-and-rebuild under the same
 * name would redefine the index that build names, and once two builds each
 * carry one with their own definition, each would rebuild the other's on
 * alternate opens, under the write lock on a hook's open path.
 *
 * NAMED IN THE READ. With no statistics the planner keeps the scoped read on
 * idx_audit_outbox_owed even with this index present, so the read says
 * `INDEXED BY idx_audit_scope_owed`. The ledger prepares that statement when it
 * is constructed, so this index must exist on EVERY store, a machine
 * attachment's and a never-attached one's included, or opening the store fails
 * with `no such index`. A store that owes nothing holds it empty.
 *
 * WHAT A WRITE PAYS. Only a row that becomes, or stops being, owed and
 * unsettled touches it. Recording a capture does not, the predicate being false
 * for it, so the capture write path is unchanged (`bench/capture.bench.ts`);
 * nor does a claim, which changes no column the index names. Marking a row owed
 * adds an entry and settling it removes one. Measured on a generated store of
 * 100,000 captures with 4 KB prompts, built through this package's API:
 *   - the consent-time bulk mark: 925 ms without the index, 960 ms with it;
 *   - settling all of them: 9676 ms without, 10240 ms with.
 *
 * THE FIRST OPEN AFTER AN UPGRADE BUILDS IT, on the hook's open path, holding
 * the write lock. The build reads every row's record header, which is all the
 * predicate needs for a row nothing owes or one already settled, and follows a
 * body's overflow chain only to compute the key of an owed, unsettled capture.
 * Measured on fresh handles, with the store in the OS file cache:
 *   - 100,000 captures with 4 KB prompts (519 MB), none owed: 21 ms;
 *   - the same 100,000, all owed and unsettled: 150 ms;
 *   - 20,000 captures with 40 KB prompts (841 MB), all owed and unsettled:
 *     131 ms, about 6.5 microseconds a capture;
 *   - the same 20,000, all settled: 5.15 ms;
 *   - 120,000 captures with 40 KB prompts (5047 MB), none owed:
 *     27 ms; all owed and unsettled: 810 ms.
 * A cold cache was not measured. Against the 800 ms decision-path budget
 * (`DECISION_PATH_BUDGET_MS`, in plugin-runtime's forward policy), the first
 * open after the upgrade took 151 ms on the 100,000-capture store and
 * 136 ms on the 20,000-capture store above: both inside it. The largest
 * store measured, the 120,000-capture one above with every capture owed and
 * unsettled, was PAST it: an 810 ms build and an 833 ms first open. At
 * that store's own rate, 6.8 microseconds a capture, the line is about
 * 118,000 unsettled captures of that size at once, as a consent grant on a
 * large store can leave it before its first drain finishes. Past that, the
 * first open after the upgrade spends longer than the budget on the build,
 * once.
 *
 * NOT DEFERRED, though `deferred-migrations.ts` in the schema package keeps
 * index builds that walk capture bodies off the hook path. Those indexes carry
 * columns computed from every capture's attribute bag, so their build walks
 * every capture's body; this one's predicate is answered from each row's record
 * header, so its build walks only the owed, unsettled ones, and with the store
 * cached its cost follows the outbox, not the store. Off the OS cache the
 * build also pays a pass over every row's record header, and single samples
 * on the largest store measured far slower than its medians. And a deferred
 * index needs a read that works without it, where this read names it. The
 * hazard that rule guards against applies here past the host's timeout: a hook
 * killed mid-build rolls the index back, and the next open starts it again,
 * under the write lock, so a build that never fits the timeout never lands.
 *
 * A BUILD THAT FAILS FAILS THE OPEN, as the indexes ensureSyncedAtColumn builds
 * do. Nothing here catches, so SQLITE_BUSY after the busy timeout, SQLITE_FULL
 * or SQLITE_READONLY propagates out of `openLocalDatabase`, and a plugin hook,
 * which opens the store fail-open, goes without it for that call. The build is
 * one statement, so a failure leaves nothing behind and the next open builds
 * it again. An opener that meets another opener's build waits for the write
 * lock up to its busy timeout (2 s) and then finds the index there, which
 * `IF NOT EXISTS` makes a no-op; a build that outlasts that wait fails the
 * waiting open with SQLITE_BUSY, and its next open finds the index.
 */
export const SCOPE_OWED_INDEX_DDL =
  'CREATE INDEX IF NOT EXISTS idx_audit_scope_owed ON audit_events (scope_key, event_type, started_at) WHERE outbox_owed = 1 AND synced_at IS NULL';

/**
 * Install idx_audit_scope_owed if this store lacks it; see SCOPE_OWED_INDEX_DDL.
 *
 * GUARDED on `audit_events` being a TABLE and on all three columns the index
 * names: `scope_key`, which it indexes, and `outbox_owed` and `synced_at`,
 * which its predicate tests. A store missing any of them is left alone, a
 * no-op, rather than failing its open on `no such column`, or on `views may not
 * be indexed` for a view of that name: PRAGMA table_xinfo lists a view's
 * columns, so the column guards alone would pass one. That makes the function
 * total on its own; it does not lean on its caller. applyMigrations runs it
 * after ensureSyncedAtColumn (which adds `outbox_owed` and `synced_at`) and
 * directly after ensureScopeKeyColumn, so on a store it opens all of them are
 * there.
 *
 * ITS OWN STEP, not a line in ensureScopeKeyColumn: that function returns early
 * whenever the column already exists, which is every store an earlier build
 * opened, so a build placed there would never reach one of them.
 *
 * NO SECOND CHECK under a lock, unlike the column's, which needs one only
 * because `ADD COLUMN` has no `IF NOT EXISTS`. This statement has it.
 */
export function ensureScopeOwedIndex(db: DatabaseSync): void {
  if (!schemaObjectExists(db, 'table', 'audit_events')) return;
  const columns = columnNames(db, 'audit_events', { includeGenerated: true });
  const complete = ['scope_key', 'outbox_owed', 'synced_at'].every((c) => columns.includes(c));
  if (!complete) return;
  db.exec(SCOPE_OWED_INDEX_DDL);
}

// Worktree-scan bookkeeping: which files the scanner has already run under which
// ruleset, so a /aka:scan re-run skips unchanged files without re-reading them.
// Plugin-local, so like `synced_at` it stays out of the canonical schema and is
// created here, idempotently. Tenant-free like the rest of the local store —
// one row per absolute path.
//
// `scope_key` is the repository the file was in when it was last READ: its
// canonical `host/owner/repo`, or NULL for a file in no repository with a remote
// and for every row written before the column existed. It is what lets a file
// that has since been deleted still be attributed to the repository it was in,
// which the disk can no longer say once a directory has been replaced or reused.
//
// `scope_root` is the absolute directory of that repository (the directory
// holding its `.git`), recorded beside the key. NULL means the file was in no
// repository, and also marks every row written before the column existed. It is
// what lets a scan tell a file that has moved to a repository inside the recorded
// one from a file whose recorded repository has lost its `.git` and now climbs to
// one around it: the first moves the row, the second does not. The scanner's
// `repositoryToRecord` (in its `scan.ts`) states the rule and lists the rows a
// scan never refreshes.
//
// A fresh store gets both from the CREATE; a store whose table predates either
// gains it from its own guarded ALTER below. Each column is checked on its own,
// because a store made by a build that recorded the key before it recorded the
// root has one and not the other.
//
// Older builds are unaffected by the columns. They INSERT by named column, so
// theirs stay NULL, and they never read them. What one cannot do is clear them: an
// older build that re-reads a path leaves the key and root a newer build recorded
// for it. That only arises on a machine that runs both. A later scan with a
// register corrects such a row when its file is still in the repository the row
// names or in one inside it, and leaves it as it is otherwise.
function ensureScanLedgerTable(db: DatabaseSync): void {
  db.exec(`CREATE TABLE IF NOT EXISTS scan_ledger (
    path TEXT PRIMARY KEY,
    mtime TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    ruleset_hash TEXT NOT NULL,
    scanned_at INTEGER NOT NULL,
    scope_key TEXT,
    scope_root TEXT
  )`);
  ensureScanLedgerScopeKeyColumn(db);
  ensureScanLedgerScopeRootColumn(db);
}

export const SCAN_LEDGER_SCOPE_KEY_DDL = 'ALTER TABLE scan_ledger ADD COLUMN scope_key TEXT';
export const SCAN_LEDGER_SCOPE_ROOT_DDL = 'ALTER TABLE scan_ledger ADD COLUMN scope_root TEXT';

/**
 * Install `scan_ledger.scope_key` if this store's table lacks it.
 *
 * Guarded by table_info, which lists an ordinary column, and by the table
 * itself first, for the reason `ensureSyncedAtColumn` gives. CHECKED TWICE, the
 * second time under an IMMEDIATE transaction, for the reason
 * `ensureScopeKeyColumn` gives: every store that predates the column gains it on
 * its first open after an upgrade, and several hook processes open the store at
 * once. Two that both saw it absent would both ALTER, and the loser's
 * `duplicate column name` would fail that hook's whole open.
 */
export function ensureScanLedgerScopeKeyColumn(db: DatabaseSync): void {
  ensureScanLedgerColumn(db, 'scope_key', SCAN_LEDGER_SCOPE_KEY_DDL);
}

/**
 * Install `scan_ledger.scope_root` if this store's table lacks it, checked on
 * its own and twice, for the reasons `ensureScanLedgerScopeKeyColumn` gives.
 */
export function ensureScanLedgerScopeRootColumn(db: DatabaseSync): void {
  ensureScanLedgerColumn(db, 'scope_root', SCAN_LEDGER_SCOPE_ROOT_DDL);
}

function ensureScanLedgerColumn(db: DatabaseSync, column: string, ddl: string): void {
  if (!schemaObjectExists(db, 'table', 'scan_ledger')) return;
  if (hasScanLedgerColumn(db, column)) return;
  withTransaction(
    db,
    () => {
      if (!hasScanLedgerColumn(db, column)) db.exec(ddl);
    },
    'IMMEDIATE',
  );
}

function hasScanLedgerColumn(db: DatabaseSync, column: string): boolean {
  return columnNames(db, 'scan_ledger').includes(column);
}

// Bookkeeping for the background drain of already-recorded activity: which
// deployment the `synced_at` stamps on audit_events were made against, where the
// backlog ENDS, and which process is currently draining. Plugin-local, so like `synced_at` it stays out
// of the canonical schema and is created here, idempotently.
//
// ONE ROW, pinned by the CHECK: this is a singleton record, and a table that
// could hold two would let two drains each believe they held the claim.
//
// `backlog_before` is FROZEN when the deployment is first recorded and is not
// re-derived afterwards. It has to be: the attachment's own `attachedAt` moves
// forward on every re-attach, and a key ROTATION is a re-attach — so a boundary
// read from settings each pass would widen after a rotation to cover rows the
// live forward path had already delivered, and re-sending a session root
// overwrites its resolved inventory ids with nothing.
//
// The endpoint is stored as a FINGERPRINT rather than a URL. Nothing here needs
// to read the address back — the only question asked of it is "is this the same
// deployment the stamps were made against", which a hash answers — and a hash
// cannot be mistaken for a place to send anything.
//
// Every column outside the key is nullable: an unclaimed table is the resting
// state, and a claim is released by writing nulls back rather than by deleting
// the row.
function ensureHistorySyncTable(db: DatabaseSync): void {
  db.exec(`CREATE TABLE IF NOT EXISTS history_sync (
    id                   INTEGER PRIMARY KEY CHECK (id = 1),
    endpoint_fingerprint TEXT,
    backlog_before       INTEGER,
    owner_pid            INTEGER,
    owner_host           TEXT,
    acquired_at          INTEGER,
    heartbeat_at         INTEGER
  )`);
  // Added after the table first appeared on a development branch, so a store
  // created by one of those builds gains it here rather than silently lacking
  // the column every read below names. Same guard shape as ensureSyncedAtColumn.
  if (!columnNames(db, 'history_sync').includes('backlog_before')) {
    db.exec('ALTER TABLE history_sync ADD COLUMN backlog_before integer');
  }
}

// Idempotent installer for the installed_packs write gate (canonical source:
// the 0006_magenta_flatman migration) — the in-database control that stops
// already-shipped legacy binaries from rewriting installed pack content.
// DDL mirrors the migration byte-for-byte modulo the
// IF NOT EXISTS / OR IGNORE guards; any semantic change to the gate MUST land
// in the migration first and be mirrored here. Unlike the other ensure*
// helpers this one guards a SECURITY invariant, so it self-heals the trigger
// and seed row on ANY store shape — including stores whose migration tag was
// adopted via the evidence probe (which cannot see triggers or rows) without
// the trigger ever executing.
//
// The seed statement takes the write lock even when the row is there, so it is where
// an open meets a writer that holds on past the busy timeout. With `readWhileLocked`
// that ends the wait and not the open, provided the row is there, and the answer is
// `true`. A store that cannot be written at all is refused here in either case.
function ensureWriteGateTrigger(db: DatabaseSync, readWhileLocked: boolean): boolean {
  let wentOnLocked = false;
  db.exec(`CREATE TABLE IF NOT EXISTS \`_pack_write_gate\` (
	\`id\` integer PRIMARY KEY NOT NULL,
	\`open\` integer DEFAULT 0 NOT NULL,
	CONSTRAINT "ck_pack_write_gate_single_row" CHECK("_pack_write_gate"."id" = 1)
)`);
  try {
    db.exec('INSERT OR IGNORE INTO _pack_write_gate (id, open) VALUES (1, 0)');
  } catch (error) {
    if (!readWhileLocked || !isBusy(error)) throw error;
    if (db.prepare('SELECT 1 FROM _pack_write_gate WHERE id = 1').get() === undefined) throw error;
    waitBriefly(db);
    wentOnLocked = true;
  }
  // The trigger's BODY targets installed_packs — its own IF NOT EXISTS guards
  // the trigger/table/row, not that table, so probe it exists first (the
  // same table-existence idiom as ensureSyncedAtColumn/ensureTokenUsageColumns
  // above): installed_packs is never dropped by anything in this codebase,
  // but a CREATE TRIGGER … ON installed_packs would throw outright if it
  // ever were, and self-healing a security control must not depend on that
  // never happening.
  if (!schemaObjectExists(db, 'table', 'installed_packs')) return wentOnLocked;
  db.exec(`CREATE TRIGGER IF NOT EXISTS trg_installed_packs_write_gate
BEFORE UPDATE OF version, name, rules_json ON installed_packs
WHEN (SELECT open FROM _pack_write_gate WHERE id = 1) IS NOT 1
BEGIN SELECT RAISE(IGNORE); END`);
  return wentOnLocked;
}

// Just-blocked detection bookkeeping for the exception approve flow: when an
// enforcing policy blocks/redacts, the hook records what fired — a short
// reference plus the rule and the KEYED FINGERPRINT of the value (never the
// value itself) — so the CLI can grant an exception without the user retyping
// the secret. Rows live ~30 minutes (swept on every write by the repository).
// Plugin-local, so like `scan_ledger` it stays out of the canonical schema —
// where the durable `exceptions` table lives — and is created here,
// idempotently.
function ensureBlockedDetectionsTable(db: DatabaseSync): void {
  db.exec(`CREATE TABLE IF NOT EXISTS blocked_detections (
    reference TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    value_fingerprint TEXT NOT NULL,
    key_version INTEGER NOT NULL,
    masked_value TEXT NOT NULL,
    session_id TEXT,
    repo TEXT,
    blocked_at INTEGER NOT NULL
  )`);
}

// Runtime ReDoS timing cache: one row per rule (by content hash of its
// pattern+flags) recording the one-time adversarial-probe verdict for a
// regex rule sourced from a pulled or custom pack. Plugin-local, so like
// `scan_ledger` it stays out of the canonical schema and is created here,
// idempotently.
function ensureRuleProbeCacheTable(db: DatabaseSync): void {
  db.exec(`CREATE TABLE IF NOT EXISTS rule_probe_cache (
    rule_key TEXT PRIMARY KEY,
    verdict TEXT NOT NULL,
    worst_probe_ms REAL NOT NULL,
    checked_at INTEGER NOT NULL
  )`);
}
