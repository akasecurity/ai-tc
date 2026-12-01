import { randomUUID } from 'node:crypto';

import type { DetectedFindingWithKey, ExceptedHit, IngestEvent } from '@akasecurity/schema';
import { EXCEPTED_HITS_KEPT_PER_GRANT } from '@akasecurity/schema';
import { beforeEach, describe, expect, it } from 'vitest';

import type { LocalDatabase } from '../../src/database.ts';
import { corpusConnection } from '../helpers/corpus.ts';
import { useTempStore } from '../helpers/temp-store.ts';

const store = useTempStore('aka-excepted-hits-', { migrated: true });
let db: LocalDatabase;

beforeEach(() => {
  db = store.open();
});

const TEXT = 'send EX_SECRET_MARKER and EX_PII_MARKER';

function eventAt(occurredAt: string): IngestEvent {
  return {
    id: randomUUID(),
    sourceTool: 'claude-code',
    kind: 'prompt',
    occurredAt,
    contentHash: randomUUID(),
    content: TEXT,
  };
}

function hit(event: IngestEvent, exceptionId: string, start = 5): ExceptedHit {
  return {
    id: randomUUID(),
    exceptionId,
    eventId: event.id,
    ruleId: 'ex/secret-marker',
    category: 'secret',
    severity: 'high',
    span: { start, end: start + 16 },
    maskedMatch: 'EX***ER',
    line: 1,
    col: start + 1,
    detectedAt: event.occurredAt,
  };
}

function finding(event: IngestEvent): DetectedFindingWithKey {
  return {
    id: randomUUID(),
    eventId: event.id,
    ruleId: 'ex/pii-marker',
    category: 'pii',
    severity: 'medium',
    span: { start: 26, end: 39 },
    maskedMatch: 'EX***ER',
    actionTaken: 'redact',
    confidence: 0.9,
  };
}

function rowCount(table: string): number {
  const row = corpusConnection(db).prepare(`SELECT count(*) AS n FROM ${table}`).get() as {
    n: number;
  };
  return row.n;
}

describe('recordCapture — excepted hits', () => {
  it('stores an excepted hit under its grant and never as a finding', async () => {
    const event = eventAt(new Date().toISOString());
    const excepted = hit(event, 'grant-1');
    db.recordCapture(event, [finding(event)], undefined, undefined, [excepted]);

    const [stored] = db.exceptedHits.listForException('grant-1');
    // Linked to the stored capture row, which the store keys by its own id.
    expect(stored).toEqual({ ...excepted, eventId: stored?.eventId });
    const linked = corpusConnection(db)
      .prepare('SELECT count(*) AS n FROM audit_events WHERE id = ?')
      .get(stored?.eventId ?? '') as { n: number };
    expect(linked.n).toBe(1);
    expect(rowCount('inspection_findings')).toBe(1);
    const health = await db.findings.healthSummary();
    expect(health.findings).toBe(1);
    expect(health.bySeverity.high).toBe(0);
    const overview = await db.findings.findingsOverview();
    expect(overview.findings).toBe(1);
  });

  it('records the event of a capture whose every detection was excepted', async () => {
    const event = eventAt(new Date().toISOString());
    db.recordCapture(event, [], undefined, undefined, [hit(event, 'grant-1')]);

    expect(rowCount('audit_events')).toBeGreaterThan(0);
    expect(rowCount('inspection_findings')).toBe(0);
    expect((await db.findings.healthSummary()).findings).toBe(0);
    expect(db.exceptedHits.listForException('grant-1')).toHaveLength(1);
  });

  it('writes a replayed capture once', () => {
    const event = eventAt(new Date().toISOString());
    db.recordCapture(event, [], undefined, undefined, [hit(event, 'grant-1')]);
    db.recordCapture(event, [], undefined, undefined, [hit(event, 'grant-1')]);

    expect(db.exceptedHits.listForException('grant-1')).toHaveLength(1);
  });
});

describe('SqliteExceptedHitsRepository', () => {
  it('lists one grant’s hits, newest first', () => {
    const older = eventAt('2026-11-01T10:00:00.000Z');
    const newer = eventAt('2026-11-02T10:00:00.000Z');
    db.recordCapture(older, [], undefined, undefined, [hit(older, 'grant-1')]);
    db.recordCapture(newer, [], undefined, undefined, [hit(newer, 'grant-1')]);
    db.recordCapture(newer, [], undefined, undefined, [hit(newer, 'grant-2', 26)]);

    expect(db.exceptedHits.listForException('grant-1').map((h) => h.detectedAt)).toEqual([
      newer.occurredAt,
      older.occurredAt,
    ]);
    expect(db.exceptedHits.listForException('grant-2')).toHaveLength(1);
    expect(db.exceptedHits.listForException('grant-1', 1)).toHaveLength(1);
  });

  it('keeps only a grant’s newest hits, and leaves other grants alone', () => {
    const base = Date.parse('2026-11-01T00:00:00.000Z');
    for (let i = 0; i <= EXCEPTED_HITS_KEPT_PER_GRANT; i++) {
      const event = eventAt(new Date(base + i * 60_000).toISOString());
      db.recordCapture(event, [], undefined, undefined, [hit(event, 'grant-1')]);
    }
    const other = eventAt(new Date(base).toISOString());
    db.recordCapture(other, [], undefined, undefined, [hit(other, 'grant-2')]);

    const kept = db.exceptedHits.listForException('grant-1', EXCEPTED_HITS_KEPT_PER_GRANT + 10);
    expect(kept).toHaveLength(EXCEPTED_HITS_KEPT_PER_GRANT);
    expect(kept.at(-1)?.detectedAt).toBe(new Date(base + 60_000).toISOString());
    expect(db.exceptedHits.listForException('grant-2')).toHaveLength(1);
  });
});
