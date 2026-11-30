import type { DatabaseSync, StatementSync } from 'node:sqlite';

import type { DetectionCategory, ExceptedHit, Severity } from '@akasecurity/schema';
import { EXCEPTED_HITS_KEPT_PER_GRANT } from '@akasecurity/schema';

import { allRows } from '../internal/rows.ts';

interface ExceptedHitRow {
  id: string;
  exception_id: string;
  audit_event_id: string;
  rule_id: string;
  category: string;
  severity: string;
  span_start: number;
  span_end: number;
  masked_match: string;
  line: number | null;
  col: number | null;
  finding_key: string | null;
  detected_at: number;
}

/**
 * The detections an exception grant let through, kept per grant and never
 * counted as findings. Each write keeps only a grant's newest
 * {@link EXCEPTED_HITS_KEPT_PER_GRANT} hits; the grant's own use count is the
 * running total.
 */
export class SqliteExceptedHitsRepository {
  private readonly insertStmt: StatementSync;
  private readonly pruneStmt: StatementSync;
  private readonly listStmt: StatementSync;

  constructor(db: DatabaseSync) {
    this.insertStmt = db.prepare(
      `INSERT OR IGNORE INTO excepted_hits
         (id, exception_id, audit_event_id, rule_id, category, severity,
          span_start, span_end, masked_match, line, col, finding_key, detected_at)
       VALUES
         (:id, :exceptionId, :auditEventId, :ruleId, :category, :severity,
          :spanStart, :spanEnd, :maskedMatch, :line, :col, :findingKey, :detectedAt)`,
    );
    this.pruneStmt = db.prepare(
      `DELETE FROM excepted_hits
        WHERE exception_id = :exceptionId
          AND id NOT IN (
            SELECT id FROM excepted_hits
             WHERE exception_id = :exceptionId
             ORDER BY detected_at DESC, id DESC
             LIMIT :kept)`,
    );
    this.listStmt = db.prepare(
      `SELECT * FROM excepted_hits
        WHERE exception_id = :exceptionId
        ORDER BY detected_at DESC, id DESC
        LIMIT :limit`,
    );
  }

  /** Record one hit under `auditEventId`, then prune its grant to the newest it keeps. */
  insert(hit: ExceptedHit, auditEventId: string): void {
    this.insertStmt.run({
      id: hit.id,
      exceptionId: hit.exceptionId,
      auditEventId,
      ruleId: hit.ruleId,
      category: hit.category,
      severity: hit.severity,
      spanStart: hit.span.start,
      spanEnd: hit.span.end,
      maskedMatch: hit.maskedMatch,
      line: hit.line ?? null,
      col: hit.col ?? null,
      findingKey: hit.findingKey ?? null,
      detectedAt: Date.parse(hit.detectedAt),
    });
    this.pruneStmt.run({ exceptionId: hit.exceptionId, kept: EXCEPTED_HITS_KEPT_PER_GRANT });
  }

  /** A grant's newest hits, newest first. */
  listForException(exceptionId: string, limit = EXCEPTED_HITS_KEPT_PER_GRANT): ExceptedHit[] {
    return allRows<ExceptedHitRow>(this.listStmt, { exceptionId, limit }).map(toExceptedHit);
  }
}

function toExceptedHit(row: ExceptedHitRow): ExceptedHit {
  return {
    id: row.id,
    exceptionId: row.exception_id,
    eventId: row.audit_event_id,
    ruleId: row.rule_id,
    category: row.category as DetectionCategory,
    severity: row.severity as Severity,
    span: { start: row.span_start, end: row.span_end },
    maskedMatch: row.masked_match,
    ...(row.line === null ? {} : { line: row.line }),
    ...(row.col === null ? {} : { col: row.col }),
    ...(row.finding_key === null ? {} : { findingKey: row.finding_key }),
    detectedAt: new Date(row.detected_at).toISOString(),
  };
}
