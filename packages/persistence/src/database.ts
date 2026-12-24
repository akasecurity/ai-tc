import { randomUUID } from 'node:crypto';
import { dirname, join, sep } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import type {
  AuditEventInput,
  CaptureAttributes,
  ConfigInventoryReport,
  ConfigScanRecord,
  DetectedFindingWithKey,
  ExceptedHit,
  IngestEvent,
  InventoryContext,
  InventoryFacets,
  InventoryInput,
  ProjectFilesScan,
  ResolvedInventory,
} from '@akasecurity/schema';
import {
  captureDefinitionVersion,
  DEFERRED_MIGRATION_TAGS,
  EventKind,
  isoToEpochMillis,
  toCaptureAttributes,
  toCaptureDefinitionInput,
} from '@akasecurity/schema';

import { computeConfigPostureFindingKey } from './finding-key.ts';
import { captureId } from './ids.ts';

/**
 * The capture GRAIN — the event kinds whose row carries `content`.
 *
 * Read only by `markAuditEventsDelivered`, to keep the structural stamp off the
 * capture lane's rows. Built from `EventKind.options` so it cannot drift from
 * the enum the capture path is defined by.
 */
const CAPTURE_GRAIN: ReadonlySet<string> = new Set<string>(EventKind.options);
import { BUSY_TIMEOUT_MS, setBusyTimeout } from './internal/busy-timeout.ts';
import {
  backupPath,
  discardStore,
  moveStoreAside,
  reapStalePartials,
  snapshotStore,
} from './internal/snapshot.ts';
import { registerSqlFunctions } from './internal/sql-functions.ts';
import { escapeLikePattern } from './internal/sql-text.ts';
import { failOpenTransaction, withTransaction } from './internal/transactions.ts';
import { akaWarn } from './internal/warn.ts';
import { assertStoreOpenAllowed } from './live-store-guard.ts';
import { applyMigrations, isForeignSqliteLineage } from './migrations.ts';
import type { ModPolicySources } from './mod-policy-snapshot.ts';
import { refreshModPolicySnapshot } from './mod-policy-snapshot.ts';
import { DB_FILENAME, ensureDataDirSync, tightenPerms } from './paths.ts';
import { SqliteActivityRepository } from './repositories/activity.ts';
import { SqliteAllowRulesRepository } from './repositories/allow-rules.ts';
import { SqliteAuditEventsRepository } from './repositories/audit-events.ts';
import { SqliteBodyRetentionRepository } from './repositories/body-retention.ts';
import { SqliteCaptureStatusRepository } from './repositories/capture-status.ts';
import { SqliteClassifiedDataRepository } from './repositories/classified-data.ts';
import { SqliteConfigInventoryRepository } from './repositories/config-inventory.ts';
import { SqliteDetectionsRepository } from './repositories/detections.ts';
import { SqliteEventsRepository } from './repositories/events.ts';
import { SqliteExceptedHitsRepository } from './repositories/excepted-hits.ts';
import { SqliteExceptionsRepository } from './repositories/exceptions.ts';
import { SqliteFindingsRepository } from './repositories/findings.ts';
import { SqliteHistorySyncRepository } from './repositories/history-sync.ts';
import { SqliteInspectionDefinitionsRepository } from './repositories/inspection-definitions.ts';
import { SqliteInspectionFindingsRepository } from './repositories/inspection-findings.ts';
import { SqliteInstalledPacksRepository } from './repositories/installed-packs.ts';
import { SqliteInventoryRepository } from './repositories/inventory.ts';
import { SqliteInventoryAssetsRepository } from './repositories/inventory-assets.ts';
import { SqlitePoliciesRepository } from './repositories/policies.ts';
import { SqlitePolicyCatalogRepository } from './repositories/policy-catalog.ts';
import { SqliteProjectFilesRepository } from './repositories/project-files.ts';
import { type ResolutionInput, SqliteResolutionsRepository } from './repositories/resolutions.ts';
import { SqliteRuleProbeCacheRepository } from './repositories/rule-probe-cache.ts';
import { SqliteScanLedgerRepository } from './repositories/scan-ledger.ts';
import { SqliteSecretVaultRepository } from './repositories/secret-vault.ts';
import { selectOpenFindingKeysForRule, SqliteSecurityRepository } from './repositories/security.ts';
import { SqliteSharesRepository } from './repositories/shares.ts';
import { SqliteSourceProjectRepository } from './repositories/source-project.ts';
import { SqliteStaleFindingsRepository } from './repositories/stale-findings.ts';
import { SqliteTranscriptRepository } from './repositories/transcript.ts';
import { purgeSampleData } from './sample-purge.ts';
import { describeStoreSkew, isSchemaShapedFailure, StoreAheadOfBuildError } from './store-skew.ts';

// InventoryContext / ResolvedInventory / InventoryFacets are the cross-mode
// shapes — they live in @akasecurity/schema (the contract spine) so the resolver
// (@akasecurity/plugin-sdk) and both DataGateways reference them without coupling to
// @akasecurity/persistence. Re-exported here for back-compat with existing imports.
export type { InventoryContext, InventoryFacets, ResolvedInventory } from '@akasecurity/schema';

/**
 * TEST-ONLY. The `DatabaseSync` this facade writes through.
 *
 * A connection-scoped fault — `PRAGMA max_page_count`, the only way to raise a
 * genuine `SQLITE_FULL` without a real full disk — binds to one connection, not
 * to the file. Without this the store's blanket fail-open closures
 * (`recordCapture` and friends, below) could not be faulted at all: they close
 * over the connection opened here, a second handle on the same file carries none
 * of the cap, and those closures are the whole reason the fault tests exist.
 *
 * Three properties are load-bearing:
 *
 * - **Symbol-keyed and NOT re-exported from `src/index.ts`.** The package's
 *   `exports` map is `"." -> "./src/index.ts"` plus `"./sqlite-free"`, which
 *   serves a subset of the root's bindings and never loads this module (both
 *   held by `test/sqlite-free-entry.test.ts`), so no other package can reach
 *   `database.ts` to name this. Test-only is structural here, not a request.
 * - **A plain enumerable data property, never a getter.** Test helpers hand out
 *   `{ ...db, close }` wrappers (`test/helpers/temp-store.ts`), and object
 *   spread copies own enumerable properties — symbol keys included. Make it
 *   non-enumerable and every wrapped handle silently loses the seam instead of
 *   failing.
 * - **It grants nothing the process did not already have.** Any code running
 *   here can open the store file directly with `node:sqlite`; the store's
 *   protection is the 0600 file mode, not the reachability of a handle.
 *
 * The handle is closed by `close()` like any other reference to it — a caller
 * holding this after that holds a closed connection.
 */
export const UNSAFE_TEST_ONLY_RAW_HANDLE: unique symbol = Symbol(
  'aka.persistence.unsafeTestOnlyRawHandle',
);

/** A value held in the vault, and the pointer stored in its place. */
export interface VaultedValue {
  raw: string;
  pointer: string;
}

/**
 * The local SQLite store under <dir>/aka.db — the writer of events/findings
 * for the plugin/CLI. Uses the Node 24+ builtin node:sqlite (no native dep,
 * tsup-bundleable), applies the canonical schema from @akasecurity/schema on
 * open, and seeds default per-category policies. The repositories are bound to
 * this open handle. Single-node: one machine, one owner, one store.
 *
 * `dir` is the resolved data directory (e.g. ~/.aka/data, computed by the SDK's
 * layout helpers) — persistence is layout-agnostic and only needs the path.
 */
export interface LocalDatabase {
  // Whether this open waited out another connection's lock and went on to read,
  // which only `readWhileLocked` allows.
  readonly openedWhileLocked: boolean;
  readonly events: SqliteEventsRepository;
  readonly findings: SqliteFindingsRepository;
  readonly policies: SqlitePoliciesRepository;
  readonly installedPacks: SqliteInstalledPacksRepository;
  // Worktree-scan skip ledger (path + mtime + hash per ruleset) — written by the
  // scanner so /aka:scan re-runs skip unchanged files, including clean ones.
  readonly scanLedger: SqliteScanLedgerRepository;
  // Delivery ledger over audit_events.synced_at, plus the singleton claim that
  // keeps two background drains off the same rows.
  readonly historySync: SqliteHistorySyncRepository;
  // Storage for the reversible secret vault. The crypto and the policy around
  // it live in src/vault; this is only the rows.
  readonly secretVault: SqliteSecretVaultRepository;
  // Detection-exception grants (canonical `exceptions` table: fingerprint-keyed,
  // consumed at enforcement time) + the short-lived blocked-detections ledger
  // the CLI approve flow reads.
  readonly exceptions: SqliteExceptionsRepository;
  // Allow rules: the exceptions a person writes for data they own.
  readonly allowRules: SqliteAllowRulesRepository;
  // finding_resolution writer/reader (a user's disposition of a finding, keyed
  // by finding_key so it survives a later re-scan's fresh row id) — a
  // plugin-local table like scan_ledger, outside the canonical drizzle schema
  // helpers. Read/written by the scanner's resolution diff + the CLI/web-ui
  // resolution surfaces.
  readonly resolutions: SqliteResolutionsRepository;
  // Runtime ReDoS timing cache — see SqliteRuleProbeCacheRepository. Read and
  // written by the plugin SDK's rule-registration filter, never by the
  // dashboard.
  readonly ruleProbeCache: SqliteRuleProbeCacheRepository;
  // Local body expiry: clears `audit_events.content` past a retention horizon,
  // keeping the row and its findings. Never runs on its own — a caller decides
  // the horizon and whether the sync lane is safe to touch.
  readonly bodyRetention: SqliteBodyRetentionRepository;
  // Deletes findings the current rules and folder-scan walk do not produce.
  readonly staleFindings: SqliteStaleFindingsRepository;
  // Read-only Security dashboard aggregations (severity/enforcement/timeseries/
  // top-sources/scan-coverage) over events+findings. Read by the OSS web-ui + CLI.
  readonly security: SqliteSecurityRepository;
  // Policies page reads — the built-in policy catalog (monitor/warn/redact/block)
  // with live "used by N detections" counts over installed_packs. Read by the OSS
  // web-ui. Distinct from `policies` (the raw enforcement Policy[] bundle).
  readonly policyCatalog: SqlitePolicyCatalogRepository;
  // Detections page read views (list/detail/stats) over installed_packs (+ findings
  // for the 30-day count). Read by the OSS web-ui.
  readonly detections: SqliteDetectionsRepository;
  // Data Shares page read views (grouped register / needs-review / detail / stats)
  // over share_destination/endpoint/call_site + the egress decision override, plus
  // the egress-decision write. Read/written by the OSS web-ui.
  readonly shares: SqliteSharesRepository;
  // Inventory page read views (harnesses / assets / projects / stats / project tree
  // / asset+file detail) over the asset model (inventory_asset/harness_asset/
  // project_file + overrides), plus the file-access / MCP-trust writes. Read/written
  // by the OSS web-ui. Distinct from `inventory` (the low-level meta-dimension writer).
  readonly inventoryAssets: SqliteInventoryAssetsRepository;
  // Activity page read views (today stats / session list / session detail with an
  // embedded audit timeline) reconstructed from the audit_events store. Read by the
  // OSS web-ui.
  readonly activity: SqliteActivityRepository;
  // One session's transcript, read a page of turns at a time.
  readonly transcripts: SqliteTranscriptRepository;
  // Meta data-model repositories — the generalized inventory/audit/inspection
  // tables recordCapture (below) and recordConfigScan write into.
  readonly inventory: SqliteInventoryRepository;
  readonly sourceProject: SqliteSourceProjectRepository;
  readonly auditEvents: SqliteAuditEventsRepository;
  // Read side of the browser extension's reported capture status — see
  // SqliteCaptureStatusRepository's own doc comment for why it is a separate
  // repository rather than a method on auditEvents.
  readonly captureStatus: SqliteCaptureStatusRepository;
  readonly classifiedData: SqliteClassifiedDataRepository;
  readonly inspectionDefinitions: SqliteInspectionDefinitionsRepository;
  readonly inspectionFindings: SqliteInspectionFindingsRepository;
  // The detections an exception grant let through, kept per grant and never
  // counted as findings.
  readonly exceptedHits: SqliteExceptedHitsRepository;
  // Atomic capture write: one audit_events row (event_type = the capture's
  // kind) plus one inspection_findings row per already-masked
  // DetectedFinding[] (the SDK masks before calling), resolving each finding's
  // inspection_definitions row from its ruleId. Fail-open: a locked/corrupt DB
  // or a bad row rolls back and is swallowed — dropping telemetry never breaks
  // a session.
  //
  // `scopeKey`, when non-empty, lands in the row's attribute bag as
  // `scope_key`, and so in its `scope_key` column, added AFTER the shared
  // `toCaptureAttributes` mapper has run. It is an argument rather than an
  // event field because the event is the wire shape, and the mapper is a
  // shared, published function whose every key is stored by whoever calls it:
  // this write is the one place the key may reach a row.
  //
  // `vaulted` names the values this capture's content holds as vault pointers.
  // A row for the same capture written before the vault held them still
  // carries them verbatim, so each is replaced with its pointer there too.
  //
  // `excepted` are the detections an exception grant let through. They are
  // written to excepted_hits under the same event, never as findings.
  recordCapture(
    event: IngestEvent,
    findings: DetectedFindingWithKey[],
    scopeKey?: string,
    vaulted?: readonly VaultedValue[],
    excepted?: readonly ExceptedHit[],
  ): void;
  // Close every open at-rest finding of one rule with a `dismissed`
  // disposition, and return how many finding keys that wrote. The keys are
  // selected and their rows inserted under one `BEGIN IMMEDIATE`, which takes
  // the write lock before the select, so no other writer can resolve a key
  // between the read and the write — a scan's `fixed-at-source` landing in that
  // gap would otherwise be superseded by the later dismissal and read as open
  // again. Called inside a transaction the caller already holds, it runs in
  // that transaction instead, and a resolve committed after its snapshot fails
  // the write with SQLITE_BUSY rather than being superseded. The key set is the
  // one `security.openFindingKeysForRule` returns. THROWS rather than failing
  // open: a dismissal is reported to a person as done, so a dropped one must
  // surface. The lock is taken even when the select then finds no key, so a
  // call with nothing to write still waits out busy_timeout behind another
  // writer and throws SQLITE_BUSY rather than returning 0.
  dismissOpenFindingsForRule(
    ruleId: string,
    disposition: Pick<ResolutionInput, 'method' | 'resolvedAt' | 'evidence'>,
  ): number;
  // Stamp a capture the LIVE forward already delivered, so the outbox does not
  // offer it again. Keyed on the same tuple `recordCapture` writes the row
  // under, and settled through the same statement a drain uses, so the two
  // delivery paths leave a row in one indistinguishable state. Attached mode
  // only — nothing forwards in standalone, so nothing stamps. Fail-open.
  markCaptureDelivered(event: IngestEvent, atMs: number): void;
  /** Record that a live forward did not deliver this capture, so the drain owes it. */
  markCaptureOwed(event: IngestEvent): void;
  // Stamp structural events the LIVE forward already delivered — the sibling of
  // markCaptureDelivered for the lane `partition()` counts. Without it a
  // successfully forwarded session/llm_call/tool_call row is indistinguishable
  // from one that was dropped. Settled through the same statement a drain uses.
  // Attached mode only. Fail-open.
  markAuditEventsDelivered(events: readonly AuditEventInput[], atMs: number): void;
  // Idempotent upsert of the session's host/harness/account/project dimensions
  // by content-addressed id, in one transaction. Returns the resolved ids to
  // stamp onto the Session audit row. Fail-open: returns {} if the DB is
  // unavailable — inventory resolution must never break a session.
  ensureInventory(ctx: InventoryContext): ResolvedInventory;
  // One config scan, atomically: skill/hook inventory upserts + the config_scan
  // audit event + (when present) the posture definitions and their findings —
  // one transaction, so a torn scan never persists. Finding rows are minted
  // here: random row id, audit_event_id = the scan event, and the
  // content-addressed inspection_definition_id resolved from the finding's
  // (ruleId, version) natural key against the record's definitions. Fail-open.
  recordConfigScan(record: ConfigScanRecord): void;
  // One project-file scan, atomically: upsert every walked file and prune rows
  // the scan did not re-see (skipped for a truncated scan — a partial walk must
  // never shrink the tree). Backs the Inventory page's real file tree. Fail-open:
  // an empty scan or a locked DB leaves the stored tree untouched.
  recordProjectFiles(projectId: string, scan: ProjectFilesScan): void;
  // Self-heal for the pre-worktree-fix resolver bug: fold source_project rows
  // minted for a linked-worktree CHECKOUT PATH (the session's own worktree root,
  // or anything under <headRoot>/.claude/worktrees/) into the repo's canonical
  // row — remapping their audit-event references (FK) before deleting. One
  // session with the fixed plugin permanently clears a store's ghost projects.
  // Fail-open.
  reconcileWorktreeProjects(
    canonicalId: string,
    headRoot: string,
    worktreeRoot: string,
    supersededUrls?: readonly string[],
  ): void;
  // The Skills & Hooks read surface: artifacts seen by the latest scan, with
  // statuses derived at read time from that scan's open posture findings.
  configInventoryReport(): ConfigInventoryReport;
  // Filter-facet values for the read surfaces, read from the small Inventory
  // dimension (with the generated-column indexes), never the audit fact.
  facets(): InventoryFacets;
  // One-shot cleanup of the RETIRED demo/sample dataset from stores created by
  // previously shipped builds — the product seeds no sample data anymore.
  // Deletes exactly the provenance='sample' / `sample:`-prefixed rows, leaving
  // real scanned/ingested rows. Idempotent + fail-open; invoked by the web-ui
  // bootstrap, not the plugin's hot path.
  purgeSampleData(): void;
  // Runs `fn` inside a single SQLite transaction on this handle: BEGIN, then
  // COMMIT on resolve or ROLLBACK on throw (the rejection propagates). Do not
  // call this from inside another transaction.
  transaction<T>(fn: () => Promise<T> | T): Promise<T>;
  close(): void;
  /**
   * TEST-ONLY — see UNSAFE_TEST_ONLY_RAW_HANDLE. No product code reads this;
   * `packages/eslint-config/test/test-only-seam.test.js` fails the workspace if
   * any does.
   */
  readonly [UNSAFE_TEST_ONLY_RAW_HANDLE]: DatabaseSync;
}

// Attach the resolved host id to a harness/account descriptor — the
// intra-inventory edge (a harness/user runs on a host).
function linkHost(input: InventoryInput, hostId: string | undefined): InventoryInput {
  return hostId ? { ...input, hostId } : input;
}

// The capture row's attribute bag: exactly what the shared mapper emits, plus
// `scope_key` when the caller handed in a non-empty key. The key is merged HERE,
// after `toCaptureAttributes`, and never taught to that mapper: the mapper is a
// shared, published function, so a key it learned would be stored by every
// caller that maps an event through it, not just by this local write. A blank
// key is no key. `''` names no repository, and storing it would give the row a
// value instead of the NULL every other unkeyed row reads.
function captureAttributesOf(event: IngestEvent, scopeKey: string | undefined): CaptureAttributes {
  const attributes = toCaptureAttributes(event);
  if (scopeKey === undefined || scopeKey === '') return attributes;
  return { ...attributes, scope_key: scopeKey };
}

// Closing is cleanup: a failure here (already closed, or the close itself
// failing) must never replace the error that caused it.
function closeQuietly(db: DatabaseSync): void {
  try {
    db.close();
  } catch {
    // nothing to salvage — the caller's original error is what matters
  }
}

// Open the store with the shared PRAGMAs: WAL lets the plugin (events/findings)
// and an optional local reader share the file; busy_timeout absorbs brief
// contention; foreign keys enforce the event→finding reference. The package's
// SQL functions (sql-functions.ts) are registered on the same connection, so a
// statement prepared on it can call them.
//
// busy_timeout is set FIRST, before any statement touches the file. The
// journal_mode PRAGMA is the first statement that reads the store, and it takes
// a shared lock to do so; a connection with no busy handler is refused that lock
// immediately (SQLITE_BUSY) while another connection holds the file exclusively.
// That is an ordinary state on a WAL store shared by short-lived processes: the
// last connection to close checkpoints the log and deletes it under an exclusive
// lock, so any process opening during that checkpoint met the refusal with no
// wait at all and the whole open failed. With the timeout in place first, the
// open waits the checkpoint out like any other contended statement.
function openWithPragmas(file: string): DatabaseSync {
  const db = new DatabaseSync(file);
  try {
    setBusyTimeout(db, BUSY_TIMEOUT_MS);
    db.exec('PRAGMA journal_mode = WAL');
    db.exec('PRAGMA foreign_keys = ON');
    registerSqlFunctions(db);
  } catch (err) {
    // The OS handle exists the moment the constructor returns, but SQLite does
    // not read the file until a statement runs — so a corrupt store opens fine
    // and answers SQLITE_NOTADB here. Without this the handle leaks: on Windows
    // that keeps the file locked for the life of the process, and in the
    // long-lived dashboard server (which memoizes the handle only on success) a
    // corrupt store would leak one more on every attempt.
    closeQuietly(db);
    throw err;
  }
  return db;
}

// Move an incompatible legacy store aside (recoverable) so a fresh one can be
// created. Snapshots the store through the still-open handle with VACUUM INTO
// (see snapshotStore) — a consistent, fully-materialized single-file copy that
// folds in committed WAL frames without depending on a checkpoint. A bare rename
// of the main file plus deleting the -wal/-shm/-journal sidecars would instead
// lose any committed-but-un-checkpointed frames: SQLite checkpoints only when
// the LAST connection closes, so under the product's multi-process open model
// the close-time checkpoint does not run at all and those frames sit in the -wal
// the delete then destroys — a "recoverable" backup that silently drops the
// store's newest data.
//
// A store the snapshot cannot copy — a corrupt page, no room for a second copy —
// falls back to moving the whole set aside intact (moveStoreAside), which needs
// neither. That keeps the reset working, and the reset is the point: a store that
// can never be reset is one whose writes never work again. Only if the fallback
// also fails does the error propagate, leaving the original where it is rather
// than destroying it on a best-effort basis.
//
// The handle is closed on every path. Returns the backup path.
function backupLegacyStore(db: DatabaseSync, file: string): string {
  // Redundant with openLocalDatabase's own sweep — this function is private and
  // reached only through openAndInitialize, which only openLocalDatabase calls,
  // so nothing arrives here unswept. Kept anyway because it is cheap and this is
  // the one moment a SECOND full-size copy is about to land beside the first:
  // the sweep's contract is local to the snapshot it precedes, not inherited
  // from whatever ran before it.
  reapStalePartials(file);
  const backup = backupPath(file, 'legacy');
  let snapshotted = false;
  let snapshotError: unknown;
  try {
    snapshotStore(db, backup);
    snapshotted = true;
  } catch (error) {
    snapshotError = error;
  } finally {
    // Closed before either path touches the store files, and on the throw path
    // too: the handle is unreachable to the caller by then, so nothing else
    // could close it. On Windows a live handle blocks both the remove and the
    // fallback's rename.
    db.close();
  }

  if (!snapshotted) {
    akaWarn(
      `Could not snapshot the incompatible ${DB_FILENAME} (${String(snapshotError)}); ` +
        'moving the store aside with its sidecars instead.',
    );
    moveStoreAside(file, backup);
    return backup;
  }

  // Snapshot captured — drop the original store (main file + its now-stale
  // sidecars) so the fresh handle doesn't pair a new db with the old WAL. Only
  // reached once the backup succeeded; a clear that fails takes the backup with
  // it rather than orphaning a full-size copy per attempt (see discardStore).
  //
  // This is NOT safe against a second process running this same path: that one
  // clears and immediately recreates the store, so a clear landing in between
  // removes the store it just created and leaves it writing to an unlinked
  // inode. The race predates the snapshot — the bare rename had it too — and
  // nothing here addresses it.
  discardStore(file, backup);
  return backup;
}

/**
 * Open the store and bring it to a usable state: pragmas, the legacy-lineage
 * reset, migrations, permissions, every repository, and the default policies.
 *
 * ONE try covers all of it, because the handle is ours from the moment the
 * constructor returns and every step after that can throw — migrations on an
 * unmigratable schema, `tightenPerms` on a hostile filesystem, a repository
 * constructor's eager `db.prepare` on a schema this build does not expect (a
 * store written by a newer binary leaves `user_version` ahead, so the applier
 * skips and the prepares meet columns that are not there), `seedDefaults` on a
 * read-only disk. Guarding only some of those leaves the rest leaking the
 * handle, which is the Windows file lock this exists to prevent — so the guard
 * is one window over the whole sequence rather than one per known thrower.
 *
 * That newer-binary case is the one failure here whose remedy is not the store,
 * so it is the one the guard re-describes rather than re-throwing — and only
 * when BOTH halves hold: see `describeStoreSkew` and `isSchemaShapedFailure`.
 * Everything else propagates exactly as it arrived.
 */
function openAndInitialize(
  file: string,
  base: string,
  skipTags: ReadonlySet<string> | undefined,
  shippedRegexMatchers: readonly { pattern: string; flags: string }[],
  readWhileLocked: boolean,
) {
  let db = openWithPragmas(file);
  try {
    // A legacy (tenant-bearing) aka.db can't be migrated forward onto the
    // tenant-free lineage — same user_version space, so the applier would skip it,
    // then every write would die on NOT NULL tenant_id and be swallowed fail-open
    // (silent persistence loss). Back the old file up (recoverable) and start fresh
    // so writes work; the reset is a one-time, loud-on-stderr event.
    if (isForeignSqliteLineage(db)) {
      // Snapshot through the OPEN handle (VACUUM INTO) before it is closed and
      // the original store cleared — a bare rename after close can lose
      // un-checkpointed WAL frames. backupLegacyStore closes the handle itself,
      // on its throw path too, so there is no close to do here; the catch below
      // reaching an already-closed handle is what closeQuietly absorbs.
      const backup = backupLegacyStore(db, file);
      db = openWithPragmas(file);
      akaWarn(
        `Detected an older, incompatible (tenant-bearing) ${DB_FILENAME}; backed it up to ` +
          `${backup} and created a fresh store.`,
      );
    }

    const openedWhileLocked = applyMigrations(db, file, { skipTags, readWhileLocked });
    tightenPerms(file);

    // Rewrites the Claude Code mod's policy snapshot after any write to the
    // installed ruleset, a pack's policy, a category policy or an exception.
    // These repositories are the one door every writer (the plugin hooks, the
    // CLI, the web-ui server actions) goes through, so the hook is here and
    // not at each caller. It reads `repositories` lazily: nothing writes until
    // the object below exists, and a call before then is a no-op.
    const modPolicy: { current?: ModPolicySources } = {};
    const onPolicyStateChange = (): void => {
      if (modPolicy.current !== undefined)
        refreshModPolicySnapshot(dirname(file), modPolicy.current);
    };
    // The layout base, so the pack-policy write path can see whether this
    // machine is attached and what its control plane requires. See
    // SqliteInstalledPacksRepository's constructor for why it is optional there
    // and threaded from here.
    const installedPacks = new SqliteInstalledPacksRepository(db, base, onPolicyStateChange);
    const policies = new SqlitePoliciesRepository(db, onPolicyStateChange, installedPacks);
    const ruleProbeCache = new SqliteRuleProbeCacheRepository(db);
    const exceptions = new SqliteExceptionsRepository(db, undefined, onPolicyStateChange);
    const allowRules = new SqliteAllowRulesRepository(db, undefined, onPolicyStateChange);
    const repositories = {
      events: new SqliteEventsRepository(db),
      findings: new SqliteFindingsRepository(db),
      policies,
      installedPacks,
      scanLedger: new SqliteScanLedgerRepository(db),
      historySync: new SqliteHistorySyncRepository(db),
      secretVault: new SqliteSecretVaultRepository(db),
      exceptions,
      allowRules,
      resolutions: new SqliteResolutionsRepository(db),
      ruleProbeCache,
      bodyRetention: new SqliteBodyRetentionRepository(db),
      staleFindings: new SqliteStaleFindingsRepository(db),
      security: new SqliteSecurityRepository(db),
      detections: new SqliteDetectionsRepository(db),
      shares: new SqliteSharesRepository(db),
      policyCatalog: new SqlitePolicyCatalogRepository(installedPacks),
      inventory: new SqliteInventoryRepository(db),
      inventoryAssets: new SqliteInventoryAssetsRepository(db),
      projectFiles: new SqliteProjectFilesRepository(db),
      activity: new SqliteActivityRepository(db),
      transcripts: new SqliteTranscriptRepository(db),
      sourceProject: new SqliteSourceProjectRepository(db),
      auditEvents: new SqliteAuditEventsRepository(db),
      captureStatus: new SqliteCaptureStatusRepository(db),
      classifiedData: new SqliteClassifiedDataRepository(db),
      inspectionDefinitions: new SqliteInspectionDefinitionsRepository(db),
      inspectionFindings: new SqliteInspectionFindingsRepository(db),
      exceptedHits: new SqliteExceptedHitsRepository(db),
      configInventory: new SqliteConfigInventoryRepository(db),
    };
    modPolicy.current = {
      installedRuleset: () => installedPacks.installedRuleset(),
      readPolicies: () => policies.listPolicies(),
      activeExceptionRuleIds: () => [
        ...exceptions.activeRuleIds(),
        ...allowRules.coveredRuleIds(installedPacks.installedRuleset().rules),
      ],
      probeVerdict: (key) => ruleProbeCache.getVerdict(key)?.verdict,
      bundledRegexMatchers: () => shippedRegexMatchers,
    };
    // Seeding also moves rows an earlier build left, in two passes where the second
    // relies on what the first wrote. A lock that ends between them would let the
    // second run alone.
    if (!openedWhileLocked) policies.seedDefaults();
    return { db, openedWhileLocked, ...repositories };
  } catch (err) {
    // Asked BEFORE the close, so it reads the handle that failed rather than
    // opening a second one on a store that has already refused once.
    const skew = describeStoreSkew(db);
    closeQuietly(db);
    // BOTH halves, or the re-description is a claim about the store that this
    // failure does not support. `skew` says the store is AHEAD; the second
    // question is whether the skew is why this failed — an ahead-but-compatible
    // store refuses a chmod'd file with SQLITE_READONLY and a contended one
    // with SQLITE_BUSY, and telling its user to update AKA would be false and
    // would bury the result code they need. The predicate is an allowlist of
    // the schema shapes, so anything it does not recognise keeps the message it
    // already had — see `isSchemaShapedFailure`.
    throw skew !== null && isSchemaShapedFailure(err) ? new StoreAheadOfBuildError(skew, err) : err;
  }
}

/** What a caller can vary about opening the local store. */
export interface OpenLocalDatabaseOptions {
  /**
   * Apply the migrations named in DEFERRED_MIGRATION_TAGS on this open. Off by
   * default: each builds an index over every capture row's attribute bag, which
   * on a large store outlasts a plugin hook's host timeout, and a hook killed
   * mid-build rolls it back for the next hook to start again. The build also
   * holds the write lock throughout, and a default open writes on its way in, so
   * every other process that opens the store meanwhile waits out its busy
   * timeout and fails to open it, or with `readWhileLocked` drops what it would
   * record. Opt in only from a pass that runs with no session live, never on a
   * request path. A read that names one of those indexes has to work without it.
   */
  applyDeferredMigrations?: boolean | undefined;
  /**
   * The regex matchers the RUNNING BINARY ships (build-time bundled packs, which
   * CI has timed). The Claude Code mod scans on the host's own thread, where a
   * runaway pattern cannot be interrupted, so a regex rule enters its policy
   * snapshot only on evidence it is fast, and "the binary ships it" is the
   * strongest evidence there is. It is passed in by the caller, which knows its
   * own build, and never read back from the store: `available_packs` is a
   * mutable table any writer (another binary, a legacy writer) can fill, so
   * treating its contents as shipped would let an untimed pattern in. A caller
   * that passes nothing gets an empty set: a snapshot
   * written on its store write admits a regex only on a cached `safe` verdict
   * or an earlier snapshot's vetting, which the plugin's own sync restores.
   */
  shippedRegexMatchers?: readonly { pattern: string; flags: string }[] | undefined;
  /**
   * Open for reading when another connection holds the write lock past the busy
   * timeout, where an open would otherwise fail with SQLITE_BUSY. For a caller that
   * has to answer now and needs the store's rules more than its writes: a hook. Such
   * an open reports `openedWhileLocked`, skips its own seeding and upkeep, and its
   * writes hardly wait: a write that finds the lock held is dropped or refused as
   * usual. So the handle is for one hook, and a process that runs more closes it
   * after that one. A store that needs a migration, or that another connection holds
   * exclusively, still fails to open.
   */
  readWhileLocked?: boolean | undefined;
}

// The set a default open skips, allocated once.
const DEFERRED_TAGS: ReadonlySet<string> = new Set(DEFERRED_MIGRATION_TAGS);

export function openLocalDatabase(
  dir: string,
  options: OpenLocalDatabaseOptions = {},
): LocalDatabase {
  assertStoreOpenAllowed(dir);
  ensureDataDirSync(dir);
  const file = join(dir, DB_FILENAME);
  // A snapshot killed part-way leaves a staging directory holding a full copy of
  // the prompt corpus, and nothing else clears one: `discardStore` sweeps only
  // the store and its sidecars. The two snapshot paths below each sweep before
  // taking a copy, but both are reached only by a migration or a foreign-lineage
  // reset — so on an already-migrated store, which is every open after the
  // first, no sweep ran at all and the leftover stayed indefinitely.
  // Best-effort and age-bounded: it never touches a copy another opener has in
  // flight (see reapStalePartials).
  reapStalePartials(file);
  const {
    db,
    openedWhileLocked,
    events,
    findings,
    policies,
    installedPacks,
    scanLedger,
    historySync,
    bodyRetention,
    staleFindings,
    secretVault,
    exceptions,
    resolutions,
    ruleProbeCache,
    security,
    detections,
    shares,
    policyCatalog,
    inventory,
    inventoryAssets,
    projectFiles,
    activity,
    transcripts,
    sourceProject,
    auditEvents,
    captureStatus,
    classifiedData,
    inspectionDefinitions,
    inspectionFindings,
    exceptedHits,
    allowRules,
    configInventory,
  } = openAndInitialize(
    file,
    // `dir` is always `<base>/data` — every caller resolves it through
    // `dataDir()` — so its parent is the `~/.aka` base the layout splits into
    // settings/ and data/, and the pack-policy floor needs both halves.
    dirname(dir),
    options.applyDeferredMigrations === true ? undefined : DEFERRED_TAGS,
    options.shippedRegexMatchers ?? [],
    options.readWhileLocked === true,
  );

  // The one derivation of a capture's row id, shared by the write and the
  // delivery stamp below. Spelled once rather than at each call site: the id is
  // the join between a stored row and the id it is SENT under (see
  // `captureWireId`), and two copies of a four-part tuple is exactly the shape
  // that drifts silently — the stamp would land on no row and the outbox would
  // resend for ever, with nothing failing.
  function captureRowId(event: IngestEvent): string {
    return captureId(
      event.metadata?.sessionId ?? null,
      event.contentHash,
      event.metadata?.filePath ?? null,
    );
  }

  // Record that the LIVE path already delivered this capture, so the outbox
  // does not offer it again.
  //
  // Written through the same statement the drain settles with, so a row
  // delivered live and a row delivered by a drain are indistinguishable
  // afterwards — one delivery state, not two. Fail-open like every other write
  // here: a stamp that does not land costs a redundant resend, which the
  // receiver's id-dedup absorbs because the wire id is derived from this very
  // tuple, and never costs the session.
  function markCaptureDelivered(event: IngestEvent, atMs: number): void {
    failOpenTransaction(db, () => {
      historySync.markSynced([captureRowId(event)], atMs);
    });
  }

  // The other half of the same decision: the live forward ran and did NOT
  // confirm delivery, so the organization's copy was not made and this row is
  // owed.
  //
  // Fail-open, like every write here — but its failure is NOT its sibling's. A
  // lost `markCaptureDelivered` costs a redundant resend the receiver's id-dedup
  // absorbs; a lost `markCaptureOwed` costs the ROW, permanently and invisibly,
  // because nothing else will ever mark it. Two things sharpen that rather than
  // soften it:
  //
  //   The loss is CORRELATED with the condition. busy_timeout is 2s, or 10ms
  //   on a handle that opened past a held lock (`readWhileLocked`), and the
  //   drain child holds the write lock across a batch, so contention peaks
  //   during exactly the outage that produces owed rows — many hooks marking
  //   while a drain runs — and each SQLITE_BUSY there turns a recoverable row
  //   into an invisible one.
  //
  //   A kill between the local commit and this call does the same. The forward
  //   sits between them under an 800ms budget, so a SIGKILL in that window — a
  //   user interrupt, a harness timeout — leaves the row unmarked for ever.
  //
  // Failing CLOSED is not available: §1 forbids a hook that breaks the session,
  // and this runs on the decision path. What is available is not pretending the
  // window is not there, which is why it is written down here rather than in a
  // review thread.
  function markCaptureOwed(event: IngestEvent): void {
    failOpenTransaction(db, () => {
      historySync.markCaptureOwed(captureRowId(event));
    });
  }

  // Record that the LIVE path already delivered these structural events.
  //
  // No id derivation: `AuditEventInput.id` is the primary key the local write
  // used and the id `pgAuditValues` stores verbatim, so the row, the wire and
  // this stamp share one id space. Batched into a single transaction because a
  // forwarded batch settles as a unit and N transactions on the store's most
  // numerous table is a cost the session pays.
  //
  // Fail-open like every other write here: a stamp that does not land costs a
  // redundant resend the receiver's id-dedup absorbs, never the session.
  function markAuditEventsDelivered(events: readonly AuditEventInput[], atMs: number): void {
    // CAPTURE-GRAIN ROWS ARE REFUSED, and this is the guard rather than a
    // convention. `synced_at` serves two disjoint lanes off one column —
    // `pendingRows` reads the structural types, `pendingCaptureRows` reads the
    // capture ones — and both filter `synced_at IS NULL`. `recordAuditEvent`
    // accepts any `AuditEventType`, so a capture-grain event routed through it
    // would be stamped here on a forward that carried no `content`, and the
    // capture drain would never offer that row again: silent, permanent loss of
    // the text, with no error and a row that reads healthy. That is precisely
    // why `markCaptureDelivered` is a separate method, and this is what keeps
    // the two as separable as their docblocks claim.
    //
    // Derived from `EventKind` rather than from the drain's own
    // `OUTBOX_CAPTURE_EVENT_TYPES`: that one is module-private and deliberately
    // three kinds, while capture GRAIN is all four. Excluding by grain is the
    // wider, safer side of that difference — `code_change` is in neither lane
    // today, and a stamp on it would be exactly as wrong the day it joins one.
    const stampable = events.filter((event) => !CAPTURE_GRAIN.has(event.eventType));
    if (stampable.length === 0) return;
    failOpenTransaction(db, () => {
      historySync.markSynced(
        stampable.map((event) => event.id),
        atMs,
      );
    });
  }

  function dismissOpenFindingsForRule(
    ruleId: string,
    disposition: Pick<ResolutionInput, 'method' | 'resolvedAt' | 'evidence'>,
  ): number {
    let dismissed = 0;
    withTransaction(
      db,
      () => {
        const keys = selectOpenFindingKeysForRule(db, ruleId);
        resolutions.insertResolutions(
          keys.map((findingKey) => ({
            findingKey,
            status: 'dismissed' as const,
            method: disposition.method,
            resolvedAt: disposition.resolvedAt,
            evidence: disposition.evidence,
            // A dashboard dismissal is a person's, and locally that is the user.
            confirmedBy: 'user' as const,
          })),
        );
        dismissed = keys.length;
      },
      // IMMEDIATE takes the write lock at BEGIN, before the select, which is
      // what keeps a concurrent resolve out of the gap. It also makes waiting
      // on a busy writer an ordinary busy_timeout wait rather than a
      // read-to-write upgrade SQLite refuses to retry.
      'IMMEDIATE',
    );
    return dismissed;
  }

  function recordCapture(
    event: IngestEvent,
    detected: DetectedFindingWithKey[],
    scopeKey?: string,
    vaulted?: readonly VaultedValue[],
    excepted?: readonly ExceptedHit[],
  ): void {
    // Fail-open: dropping telemetry is acceptable; breaking the host session
    // is not. A locked/corrupt DB or a bad row leaves the session untouched.
    failOpenTransaction(db, () => {
      const sessionId = event.metadata?.sessionId;

      // Plant the session's structural root before the capture's own row FKs
      // onto it (see auditEvents.ensureSessionRoot for why this ordering is
      // load-bearing — INSERT OR IGNORE does not suppress a foreign-key
      // violation, so without the root the whole capture would roll back).
      if (sessionId) {
        auditEvents.ensureSessionRoot(sessionId, event.occurredAt);
      }

      // The capture's own audit row. Content-addressed on (sessionId,
      // contentHash, filePath) — captureId — so re-ingesting identical content in
      // the same session never duplicates it, yet two DISTINCT files with
      // byte-identical content stay two rows (see captureId). All four capture
      // kinds (prompt/response/code_change/tool_use) map onto AuditEventType as
      // themselves — see the superset invariant documented there.
      const auditEventId = captureRowId(event);
      auditEvents.insertAuditEvent({
        id: auditEventId,
        eventType: event.kind,
        startedAt: event.occurredAt,
        parentId: sessionId,
        rootSessionId: sessionId,
        content: event.content,
        contentHash: event.contentHash,
        attributes: captureAttributesOf(event, scopeKey),
      });
      const values = (vaulted ?? []).filter(({ raw }) => raw !== '');
      if (values.length > 0) {
        const replaceValue = db.prepare(
          'UPDATE audit_events SET content = replace(content, :raw, :pointer) WHERE id = :id',
        );
        for (const { raw, pointer } of values) {
          replaceValue.run({ id: auditEventId, raw, pointer });
        }
      }

      // Definitions first, keyed by (ruleId, version) — mirrors
      // recordConfigScan's structure — so each finding resolves its
      // content-addressed definition id without minting one itself. The capture
      // path's version folds in category+severity (captureDefinitionVersion), so
      // the map collapses to one definition upsert per distinct
      // (ruleId, category, severity) — a pack update that reclassifies a rule
      // mints a new definition row rather than being frozen at first-write.
      const definitionIds = new Map<string, string>();
      for (const finding of detected) {
        // Scope dedup to the event's session so one sensitive value crossing
        // several surfaces in one action (prompt → tool call) is recorded
        // once — the legacy cross-surface guarantee, rejoined onto the
        // generalized tables (see SqliteInspectionFindingsRepository).
        if (
          sessionId &&
          inspectionFindings.isSessionDuplicate(finding.ruleId, finding.maskedMatch, sessionId)
        ) {
          continue;
        }
        // Guard against resubmitting the identical capture: the audit event
        // row itself is content-addressed and idempotent (INSERT OR IGNORE),
        // but an in-flight finding's own row id is a fresh random uuid per
        // call, so without this check a replayed capture would duplicate its
        // findings even though its parent event never duplicates.
        if (
          inspectionFindings.isEventDuplicate(
            auditEventId,
            finding.ruleId,
            finding.maskedMatch,
            finding.span.start,
            finding.span.end,
          )
        ) {
          continue;
        }
        const key = `${finding.ruleId}@${captureDefinitionVersion(finding)}`;
        let definitionId = definitionIds.get(key);
        if (!definitionId) {
          definitionId = inspectionDefinitions.upsert(toCaptureDefinitionInput(finding));
          definitionIds.set(key, definitionId);
        }
        inspectionFindings.insertFinding({
          id: finding.id,
          auditEventId,
          inspectionDefinitionId: definitionId,
          span: finding.span,
          maskedMatch: finding.maskedMatch,
          actionTaken: finding.actionTaken,
          confidence: finding.confidence,
          findingKey: finding.findingKey ?? undefined,
          ...(finding.variableName === undefined ? {} : { variableName: finding.variableName }),
          ...(finding.location === undefined
            ? {}
            : {
                line: finding.location.line,
                col: finding.location.col,
                context: finding.location.context,
              }),
        });
      }
      for (const hit of excepted ?? []) exceptedHits.insert(hit, auditEventId);
    });
  }

  function ensureInventory(ctx: InventoryContext): ResolvedInventory {
    const resolved: ResolvedInventory = {};
    const committed = failOpenTransaction(db, () => {
      const now = Date.now();
      // Host first: harness/account rows link to it via the intra-inventory edge.
      if (ctx.host) resolved.hostId = inventory.upsert(ctx.host, now);
      if (ctx.harness) {
        resolved.harnessId = inventory.upsert(linkHost(ctx.harness, resolved.hostId), now);
      }
      // The User/Account dimension. The local store has a single owner, so
      // the account is a fixed 'local' identity.
      resolved.accountId = inventory.upsert(
        linkHost(
          {
            objectType: 'user',
            identityKey: 'local',
            attributes: { source: 'local' },
          },
          resolved.hostId,
        ),
        now,
      );
      if (ctx.project) resolved.sourceProjectId = sourceProject.upsert(ctx.project, now);
    });
    // Fail-open: inventory resolution must never break a session.
    return committed ? resolved : {};
  }

  function recordConfigScan(record: ConfigScanRecord): void {
    // Fail-open: dropping a scan is acceptable; breaking the session is not.
    failOpenTransaction(db, () => {
      // The scan's own timestamp, not Date.now(): liveness on the read side is
      // `last_seen >= scan.started_at`, so stamping the upserts with exactly
      // the scan time makes "seen by this scan" true by construction — no
      // wall-clock skew between building the record and writing it.
      const now = isoToEpochMillis(record.scanEvent.startedAt);
      for (const item of record.items) inventory.upsert(item, now);
      auditEvents.insertAuditEvent(record.scanEvent);
      // Definitions first, keyed by (ruleId, version), so each finding can
      // resolve its content-addressed definition id without the caller ever
      // minting one (the natural-key boundary — see ConfigPostureFindingInput).
      const definitionIds = new Map<string, string>();
      for (const def of record.definitions ?? []) {
        definitionIds.set(`${def.ruleId}@${def.version}`, inspectionDefinitions.upsert(def));
      }
      for (const finding of record.findings ?? []) {
        const definitionId = definitionIds.get(`${finding.ruleId}@${finding.version}`);
        // A finding whose definition isn't in the record is a caller bug;
        // skipping it keeps the write untorn rather than failing the scan.
        if (!definitionId) continue;
        // Keyed on (rule, command), so a re-scan that finds the same hook
        // moves the existing row onto this scan and keeps its first detection
        // time, rather than inserting a new finding every session.
        inspectionFindings.insertFinding({
          id: randomUUID(),
          auditEventId: record.scanEvent.id,
          inspectionDefinitionId: definitionId,
          span: finding.span,
          maskedMatch: finding.maskedMatch,
          actionTaken: finding.actionTaken,
          confidence: finding.confidence,
          findingKey: computeConfigPostureFindingKey(finding.ruleId, finding.maskedMatch),
        });
      }
    });
  }

  function recordProjectFiles(projectId: string, scan: ProjectFilesScan): void {
    // An empty scan is a failed/irrelevant walk, never "the project has no
    // files" — writing it would prune the whole stored tree. Drop it.
    if (scan.files.length === 0) return;
    // Fail-open: dropping a scan is acceptable; breaking the session is not.
    failOpenTransaction(db, () => {
      projectFiles.replaceForProject(projectId, scan, Date.now());
    });
  }

  async function transaction<T>(fn: () => Promise<T> | T): Promise<T> {
    db.exec('BEGIN');
    try {
      const result = await fn();
      db.exec('COMMIT');
      return result;
    } catch (err) {
      // ROLLBACK discards any partial writes from this transaction. A
      // rollback failure here does not replace the original error.
      try {
        db.exec('ROLLBACK');
      } catch {
        // already rolled back / no open transaction
      }
      throw err;
    }
  }

  function reconcileWorktreeProjects(
    canonicalId: string,
    headRoot: string,
    worktreeRoot: string,
    supersededUrls: readonly string[] = [],
  ): void {
    try {
      // Rows the OLD resolver minted: url = a checkout path, never a remote.
      // Two shapes are recognizable without touching the filesystem — the
      // session's own worktree root, and Claude Code's worktree convention
      // under the head repo. A worktree placed elsewhere heals when a session
      // next runs inside it (the first predicate). That predicate only applies
      // when the session IS a linked worktree: in a plain clone the two roots
      // coincide, and a row keyed by that same path is the repo's LEGITIMATE
      // identity from before a remote was added — never a ghost to fold.
      // Both flavors of each path are matched: pre-fix ghosts minted on
      // Windows carry `\`-separated urls that the posix patterns miss.
      const headPosix = headRoot.split(sep).join('/');
      const worktreePosix = worktreeRoot.split(sep).join('/');
      const exactArm = worktreeRoot === headRoot ? '' : 'url IN (:worktreePosix, :worktreeWin) OR ';
      // Identities a PREVIOUS resolver minted for THIS checkout — a local-disk
      // remote it took for an address (see resolveSupersededProjectUrls). They
      // are matched exactly, never by pattern: each is the url that resolver
      // would have written, so it names this checkout's row or nothing at all.
      // Both separator flavors, for the reason the patterns below carry them.
      const superseded = [
        ...new Set(
          supersededUrls.flatMap((url) => {
            const posix = url.split(sep).join('/');
            return [posix, posix.split('/').join('\\')];
          }),
        ),
      ];
      const supersededParams = Object.fromEntries(
        superseded.map((url, i) => [`superseded${String(i)}`, url]),
      );
      const supersededArm =
        superseded.length === 0
          ? ''
          : `url IN (${superseded.map((_, i) => `:superseded${String(i)}`).join(', ')}) OR `;
      const stale = db
        .prepare(
          `SELECT id FROM source_project
           WHERE id <> :canonicalId
             AND (${supersededArm}${exactArm}url LIKE :pattern ESCAPE '\\' OR url LIKE :patternWin ESCAPE '\\')`,
        )
        .all({
          canonicalId,
          ...supersededParams,
          ...(worktreeRoot === headRoot
            ? {}
            : { worktreePosix, worktreeWin: worktreePosix.split('/').join('\\') }),
          pattern: `${escapeLikePattern(headPosix)}/.claude/worktrees/%`,
          patternWin: `${escapeLikePattern(headPosix.split('/').join('\\'))}\\\\.claude\\\\worktrees\\\\%`,
        }) as { id: string }[];
      if (stale.length === 0) return;
      withTransaction(db, () => {
        for (const { id } of stale) {
          db.prepare(
            'UPDATE audit_events SET source_project_id = :canonicalId WHERE source_project_id = :id',
          ).run({ canonicalId, id });
          // User file-access overrides are security controls — MIGRATED, never
          // deleted. Paths are repo-relative in both rows, so they re-apply
          // cleanly on the canonical project; where the canonical row already
          // has an override for the same path, its own wins (OR IGNORE) and
          // the ghost's copy is dropped by the residual delete.
          db.prepare(
            'UPDATE OR IGNORE file_access_override SET project_id = :canonicalId WHERE project_id = :id',
          ).run({ canonicalId, id });
          db.prepare('DELETE FROM file_access_override WHERE project_id = :id').run({ id });
          db.prepare('DELETE FROM project_file WHERE project_id = :id').run({ id });
          db.prepare('DELETE FROM source_project WHERE id = :id').run({ id });
        }
      });
    } catch {
      // Fail-open: a locked store leaves the ghost rows for the next session.
    }
  }

  function facets(): InventoryFacets {
    return {
      hosts: inventory.distinctTitles('host'),
      harnesses: inventory.distinctTitles('harness'),
      osVersions: inventory.osVersions(),
      projects: sourceProject.distinctNames(),
    };
  }

  return {
    openedWhileLocked,
    events,
    findings,
    policies,
    installedPacks,
    scanLedger,
    historySync,
    bodyRetention,
    staleFindings,
    secretVault,
    exceptions,
    resolutions,
    ruleProbeCache,
    security,
    detections,
    shares,
    policyCatalog,
    inventory,
    inventoryAssets,
    activity,
    transcripts,
    sourceProject,
    auditEvents,
    captureStatus,
    classifiedData,
    inspectionDefinitions,
    inspectionFindings,
    exceptedHits,
    allowRules,
    recordCapture,
    dismissOpenFindingsForRule,
    markCaptureDelivered,
    markCaptureOwed,
    markAuditEventsDelivered,
    ensureInventory,
    recordConfigScan,
    recordProjectFiles,
    reconcileWorktreeProjects,
    configInventoryReport: () => configInventory.report(),
    facets,
    purgeSampleData: () => {
      purgeSampleData(db);
    },
    transaction,
    close: () => {
      db.close();
    },
    // Last, and a plain value rather than a getter, so `{ ...db }` carries it.
    [UNSAFE_TEST_ONLY_RAW_HANDLE]: db,
  };
}
