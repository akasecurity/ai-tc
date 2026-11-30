import type { DatabaseSync, StatementSync } from 'node:sqlite';

import { EventKind, SOURCE_TOOL } from '@akasecurity/schema';

import { globLiteral, HOME_DATA_DIRS, keptGlobs } from '../home-data-dirs.ts';
import { allRows, getRow } from '../internal/rows.ts';
import { withTransaction } from '../internal/transactions.ts';

/** A rule that runs only on some capture kinds. */
export interface RuleKindScope {
  readonly ruleId: string;
  readonly eventKinds: readonly EventKind[];
}

export interface SkippedDirs {
  /** Home directories whose application data a folder scan skips (see HOME_DATA_DIRS). */
  readonly homes: readonly string[];
  /** Absolute paths of files and directories whose findings are not judged by location. */
  readonly keep: readonly string[];
}

export interface StaleFindingsOptions {
  /** Findings of these rules are stale on every kind outside the scope, and on folder scans. */
  readonly ruleScopes: readonly RuleKindScope[];
  /**
   * Also treat folder-scan findings in directories that a scan from above skips
   * as stale. An event does not record the scanned directory, so a scan aimed
   * inside one of them matches too, unless `keep` names it. Omitted, none is.
   */
  readonly skippedDirs?: SkippedDirs | undefined;
  /**
   * Whether a deployment could still claim unsent activity. Holds every finding
   * on an undelivered event of a kind that is sent, marked owed or not.
   */
  readonly holdUnsent: boolean;
}

export interface StaleFindingsReport {
  /** Stale findings from a rule on a capture it does not run on. */
  readonly ruleScoped: number;
  /** The other stale findings: folder-scan findings in skipped directories, when asked for. */
  readonly skippedDirs: number;
  /** Stale findings kept because their event is not yet delivered to a deployment. */
  readonly held: number;
  /** Findings in skipped directories kept for being a secret, or high or critical. */
  readonly keptSevere: number;
  /** Folder-scan events left with no finding, deleted with them. */
  readonly events: number;
}

export interface StaleFindingsOutcome {
  readonly findings: number;
  readonly events: number;
}

const DEFAULT_BATCH_SIZE = 500;

// The transcript pass records its findings under this kind.
const TRANSCRIPT_KIND = 'tool_call';
const ALL_KINDS: readonly string[] = [...EventKind.options, TRANSCRIPT_KIND];

// A folder scan's event, as opposed to a plugin's worktree scan or a live write.
const FOLDER_SCAN_SQL = `(e.event_type = '${EventKind.enum.code_change}'
   AND e.source_tool = '${SOURCE_TOOL.Cli}'
   AND e.root_session_id IS NULL)`;

const SKIPPED_DIR_SQL = `(:skippedDirs = '1' AND ${FOLDER_SCAN_SQL}
   AND NOT EXISTS (SELECT 1 FROM json_each(:except) x
                    WHERE replace(e.file_path, '\\', '/') = x.value
                       OR substr(replace(e.file_path, '\\', '/'), 1, length(x.value) + 1) = x.value || '/')
   AND (instr(replace(e.file_path, '\\', '/'), '/.claude/worktrees/') > 0
        OR EXISTS (SELECT 1 FROM json_each(:prefixes) p
                    WHERE substr(e.file_path, 1, length(p.value)) = p.value
                      AND NOT EXISTS (SELECT 1 FROM json_each(:kept) k
                                       WHERE replace(e.file_path, '\\', '/') GLOB k.value))))`;

const RULE_SCOPED_SQL = `(
   (d.rule_id || ' ' || e.event_type) IN (SELECT value FROM json_each(:staleKinds))
   OR (${FOLDER_SCAN_SQL} AND d.rule_id IN (SELECT value FROM json_each(:scopedRules))))`;

const SEVERE_SQL = `(d.category = 'secret' OR d.severity IN ('high', 'critical'))`;

const STALE_SQL = `(NOT ${SEVERE_SQL} AND (${RULE_SCOPED_SQL} OR ${SKIPPED_DIR_SQL}))`;

// Queued for a deployment, being sent to one, or claimable by one, and not yet
// delivered or skipped. A deployment never claims a `code_change` later.
const UNSENT_SQL = `(e.synced_at IS NULL
   AND (e.outbox_owed IS 1
        OR e.sync_claimed_at IS NOT NULL
        OR (:holdUnsent = '1' AND e.event_type <> '${EventKind.enum.code_change}')))`;

const FROM_SQL = `FROM inspection_findings f
   CROSS JOIN audit_events e ON e.id = f.audit_event_id
   CROSS JOIN inspection_definitions d ON d.id = f.inspection_definition_id`;

interface Params {
  readonly [key: string]: string;
  readonly staleKinds: string;
  readonly scopedRules: string;
  readonly skippedDirs: string;
  readonly except: string;
  readonly prefixes: string;
  readonly kept: string;
  readonly holdUnsent: string;
}

/**
 * Deletes findings that the current rules and folder-scan walk do not produce,
 * and the folder-scan events those deletions leave empty.
 *
 * A secret, or a high or critical finding, is never deleted. Neither is a
 * finding on an event not yet delivered to a deployment, nor an event that was
 * ever owed to one, has child events, or is referenced by an excepted hit.
 * Dispositions in `finding_resolution` are kept.
 */
export class SqliteStaleFindingsRepository {
  constructor(private readonly db: DatabaseSync) {}

  /** What a prune with these options deletes and keeps, changing nothing. */
  preview(opts: StaleFindingsOptions): StaleFindingsReport {
    const params = paramsOf(opts);
    const counts = getRow<{
      ruleScoped: number | null;
      skippedDirs: number | null;
      held: number | null;
      keptSevere: number | null;
    }>(
      this.db.prepare(
        `SELECT SUM(stale AND NOT unsent AND ruled) AS ruleScoped,
                SUM(stale AND NOT unsent AND NOT ruled) AS skippedDirs,
                SUM(stale AND unsent) AS held,
                SUM(severe AND skipped) AS keptSevere
           FROM (SELECT ${STALE_SQL} AS stale, ${UNSENT_SQL} AS unsent,
                        ${RULE_SCOPED_SQL} AS ruled, ${SEVERE_SQL} AS severe,
                        COALESCE(${SKIPPED_DIR_SQL}, 0) AS skipped
                   ${FROM_SQL})`,
      ),
      params,
    );
    const events = getRow<{ n: number }>(
      this.db.prepare(
        `SELECT COUNT(*) AS n
           FROM (SELECT f.audit_event_id AS id
                   ${FROM_SQL}
                  WHERE ${FOLDER_SCAN_SQL}
                  GROUP BY f.audit_event_id
                 HAVING SUM(COALESCE(${STALE_SQL} AND NOT ${UNSENT_SQL}, 0)) = COUNT(*)) emptied
          CROSS JOIN audit_events e ON e.id = emptied.id
          WHERE ${this.removableEventSql()}`,
      ),
      params,
    );
    return {
      ruleScoped: counts?.ruleScoped ?? 0,
      skippedDirs: counts?.skippedDirs ?? 0,
      held: counts?.held ?? 0,
      keptSevere: counts?.keptSevere ?? 0,
      events: events?.n ?? 0,
    };
  }

  /** Delete every stale finding. */
  prune(opts: StaleFindingsOptions, batchSize?: number): StaleFindingsOutcome {
    let total: StaleFindingsOutcome = { findings: 0, events: 0 };
    for (const deleted of this.pruneBatches(opts, batchSize)) total = deleted;
    return total;
  }

  /**
   * Delete stale findings in one short transaction per batch, yielding the
   * running totals after each one commits. A committed batch stays deleted when
   * the caller stops or a later batch fails.
   */
  *pruneBatches(
    opts: StaleFindingsOptions,
    batchSize: number = DEFAULT_BATCH_SIZE,
  ): Generator<StaleFindingsOutcome, void> {
    const params = paramsOf(opts);
    const candidates = this.db.prepare(
      `SELECT f.rowid AS rowid, f.id AS id, f.audit_event_id AS eventId
         ${FROM_SQL}
        WHERE f.rowid > :after AND ${STALE_SQL} AND NOT ${UNSENT_SQL}
        ORDER BY f.rowid
        LIMIT :limit`,
    );
    // Both deletes test the whole predicate again under the write lock, so a
    // row changed since the candidate read is kept.
    const deleteFinding = this.db.prepare(
      `DELETE FROM inspection_findings
        WHERE id IN (SELECT f.id ${FROM_SQL}
                      WHERE f.id = :id AND ${STALE_SQL} AND NOT ${UNSENT_SQL})`,
    );
    const deleteEvent = this.db.prepare(
      `DELETE FROM audit_events
        WHERE id IN (SELECT e.id FROM audit_events e
                      WHERE e.id = :id AND ${FOLDER_SCAN_SQL}
                        AND ${this.removableEventSql()}
                        AND NOT EXISTS (SELECT 1 FROM inspection_findings f
                                         WHERE f.audit_event_id = e.id))`,
    );

    let after = 0;
    let findings = 0;
    let events = 0;
    for (;;) {
      const batch = allRows<{ rowid: number; id: string; eventId: string }>(candidates, {
        ...params,
        after,
        limit: batchSize,
      });
      const last = batch.at(-1);
      if (last === undefined) return;
      after = last.rowid;
      withTransaction(
        this.db,
        () => {
          const touched = new Set<string>();
          for (const row of batch) {
            if (changesOf(deleteFinding, { ...params, id: row.id }) === 0) continue;
            findings += 1;
            touched.add(row.eventId);
          }
          for (const id of touched)
            events += changesOf(deleteEvent, { id, holdUnsent: params.holdUnsent });
        },
        'IMMEDIATE',
      );
      yield { findings, events };
    }
  }

  // Assumes the event alias `e`.
  private removableEventSql(): string {
    const exceptedHits = getRow<{ n: number }>(
      this.db.prepare(
        `SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name = 'excepted_hits'`,
      ),
      {},
    );
    return `(e.outbox_owed IS NOT 1
      AND NOT ${UNSENT_SQL}
      AND NOT EXISTS (SELECT 1 FROM audit_events c WHERE c.parent_id = e.id)
      AND NOT EXISTS (SELECT 1 FROM audit_events c WHERE c.root_session_id = e.id)
      ${
        (exceptedHits?.n ?? 0) > 0
          ? 'AND NOT EXISTS (SELECT 1 FROM excepted_hits x WHERE x.audit_event_id = e.id)'
          : ''
      })`;
  }
}

function changesOf(stmt: StatementSync, params: Record<string, string>): number {
  return Number(stmt.run(params).changes);
}

function trimSlash(path: string): string {
  return path.replace(/[/\\]+$/, '');
}

function paramsOf(opts: StaleFindingsOptions): Params {
  const roots = (opts.skippedDirs?.homes ?? []).map(trimSlash).filter((root) => root !== '');
  return {
    holdUnsent: opts.holdUnsent ? '1' : '0',
    skippedDirs: opts.skippedDirs === undefined ? '0' : '1',
    except: JSON.stringify(
      (opts.skippedDirs?.keep ?? []).map((path) => trimSlash(path).replaceAll('\\', '/')),
    ),
    staleKinds: JSON.stringify(
      opts.ruleScopes.flatMap(({ ruleId, eventKinds }) =>
        ALL_KINDS.filter((kind) => !eventKinds.some((k) => k === kind)).map(
          (kind) => `${ruleId} ${kind}`,
        ),
      ),
    ),
    scopedRules: JSON.stringify(opts.ruleScopes.map(({ ruleId }) => ruleId)),
    prefixes: JSON.stringify(
      roots.flatMap((root) =>
        [...HOME_DATA_DIRS.keys()].flatMap((dir) => [`${root}/${dir}/`, `${root}\\${dir}\\`]),
      ),
    ),
    kept: JSON.stringify(
      roots.flatMap((root) =>
        [...HOME_DATA_DIRS].flatMap(([dir, kept]) =>
          keptGlobs(kept).map(
            (glob) => `${globLiteral(`${root.replaceAll('\\', '/')}/${dir}`)}/${glob}`,
          ),
        ),
      ),
    ),
  };
}
