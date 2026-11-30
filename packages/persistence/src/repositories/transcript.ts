import type { DatabaseSync } from 'node:sqlite';

import type {
  SourceTool as SourceToolType,
  TranscriptPage,
  TranscriptPart,
  TranscriptRow,
  TranscriptStep,
  TranscriptTurn,
} from '@akasecurity/schema';
import {
  ActionTaken,
  assembleTranscript,
  EventKind,
  Severity,
  SourceTool,
  TOOL_TO_HARNESS,
  TRANSCRIPT_ROW_TYPES,
} from '@akasecurity/schema';

import { parseJsonObject } from '../internal/json.ts';
import { allRows, getRow } from '../internal/rows.ts';
import type { TranscriptReadPort } from '../ports.ts';

/** The most turns one page holds, and how many it holds by default. */
export const TRANSCRIPT_PAGE_TURNS = 20;
/** The most steps one page holds, counting the steps that open turns. */
export const TRANSCRIPT_PAGE_STEPS = 200;

// One row past a full page, which is the row the next page starts at.
const PAGE_FETCH = TRANSCRIPT_PAGE_STEPS + 1;

const CAPTURE_TYPES: ReadonlySet<string> = new Set(EventKind.options);

const ROW_TYPES_SQL = TRANSCRIPT_ROW_TYPES.map((type) => `'${type}'`).join(', ');

const ROW_COLUMNS =
  'e.id, e.event_type, e.started_at, e.content, e.content_expired_at, e.attributes';

// What String.prototype.trim removes, so an id is blank here exactly when it is
// blank to the assembler.
const BLANKS =
  '\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff';

const FROM_SQL = `e.started_at >= :fromMs AND (e.started_at > :fromMs OR e.id >= :fromId)`;
const TO_SQL = `e.started_at <= :toMs AND (e.started_at < :toMs OR e.id < :toId)`;

// Pinned: a store with no statistics prefers the event-type index, which is
// every prompt in the store.
const PROMPTS_SQL = `
  SELECT ${ROW_COLUMNS}
    FROM audit_events e INDEXED BY idx_audit_session_prompt
   WHERE e.root_session_id = :session AND e.event_type = 'prompt' AND ${FROM_SQL}
   ORDER BY e.started_at, e.id
   LIMIT :take`;

// `calls` groups every row of the session that carries a call id, by the rule
// the assembler pairs on, with the group's first call (else its first row)
// ranked 1. `heads` are the page's steps: each step is the row it is placed by.
// The page is those rows plus the rest of their groups, wherever they lie.
//
// calls is MATERIALIZED because three places read it and each would otherwise
// rank the session again; heads because its rows bound both arms of the union.
const ROWS_SQL = `
  WITH calls AS MATERIALIZED (
    SELECT id, call_id,
           row_number() OVER (
             PARTITION BY call_id
             ORDER BY event_type <> 'tool_call', started_at, id
           ) AS place
      FROM (
        SELECT e.id, e.event_type, e.started_at,
               CASE WHEN json_valid(e.attributes)
                     AND json_type(e.attributes, '$.tool_use_id') = 'text'
                    THEN json_extract(e.attributes, '$.tool_use_id') END AS call_id,
               CASE WHEN e.event_type = 'response' AND json_valid(e.attributes)
                    THEN json_extract(e.attributes, '$.origin') END AS origin
          FROM audit_events e INDEXED BY idx_audit_session
         WHERE e.root_session_id = :session AND e.id <> :session
           AND e.event_type IN ('tool_call', 'tool_use', 'code_change', 'response')
      )
     WHERE call_id IS NOT NULL AND trim(call_id, :blanks) <> ''
       AND (origin IS NULL OR origin NOT IN ('user', 'context', 'subagent', 'assistant'))
  ),
  heads AS MATERIALIZED (
    SELECT id, started_at FROM (
      SELECT e.id, e.started_at
        FROM audit_events e INDEXED BY idx_audit_session
       WHERE e.root_session_id = :session AND e.id <> :session
         AND e.event_type IN (${ROW_TYPES_SQL})
         AND ${FROM_SQL} AND ${TO_SQL}
         AND e.id NOT IN (SELECT id FROM calls WHERE place > 1)
       ORDER BY e.started_at, e.id
       LIMIT ${String(PAGE_FETCH)}
    )
    UNION ALL
    SELECT e.id, e.started_at
      FROM audit_events e
     WHERE e.id = :session AND e.event_type = 'session' AND ${FROM_SQL} AND ${TO_SQL}
     ORDER BY started_at, id
     LIMIT ${String(PAGE_FETCH)}
  )
  SELECT ${ROW_COLUMNS}
    FROM (
      SELECT id FROM heads
      UNION ALL
      SELECT id FROM calls
       WHERE place > 1 AND call_id IN (SELECT call_id FROM calls WHERE id IN (SELECT id FROM heads))
    ) page
    CROSS JOIN audit_events e ON e.id = page.id`;

// The ids travel as one JSON array, so this is one statement whatever the page
// holds. The CROSS JOINs fix the order: the page's rows, then their findings.
const FINDINGS_SQL = `
  SELECT f.id, f.audit_event_id, f.masked_match, f.action_taken,
         d.rule_id, d.name, d.severity
    FROM json_each(:ids) page
    CROSS JOIN inspection_findings f INDEXED BY idx_inspection_findings_event
      ON f.audit_event_id = page.value
    CROSS JOIN inspection_definitions d ON d.id = f.inspection_definition_id
   ORDER BY page.key, f.span_start, f.id`;

interface StoredRow {
  id: string;
  event_type: string;
  started_at: number;
  content: unknown;
  content_expired_at: number | null;
  attributes: unknown;
}

interface StoredFinding {
  id: string;
  audit_event_id: string;
  masked_match: string;
  action_taken: string;
  rule_id: string;
  name: string;
  severity: string;
}

interface Position {
  startedAtMs: number;
  id: string;
}

const FIRST: Position = { startedAtMs: Number.MIN_SAFE_INTEGER, id: '' };
const END: Position = { startedAtMs: Number.MAX_SAFE_INTEGER, id: '' };

function encodeCursor(at: Position): string {
  return Buffer.from(`${String(at.startedAtMs)}:${at.id}`).toString('base64url');
}

// A cursor that does not decode restarts from the first page. One that does is
// a position, so it needs no row to stand at that position.
function decodeCursor(cursor: string): Position | null {
  const match = /^(-?\d{1,16}):(.+)$/s.exec(Buffer.from(cursor, 'base64url').toString('utf8'));
  const startedAtMs = Number(match?.[1]);
  const id = match?.[2];
  return id === undefined || !Number.isSafeInteger(startedAtMs) ? null : { startedAtMs, id };
}

function clampTurns(limit: number | undefined): number {
  if (limit === undefined || Number.isNaN(limit)) return TRANSCRIPT_PAGE_TURNS;
  return Math.min(Math.max(Math.trunc(limit), 1), TRANSCRIPT_PAGE_TURNS);
}

function parseBag(raw: unknown): Record<string, unknown> {
  return (typeof raw === 'string' ? parseJsonObject(raw) : undefined) ?? {};
}

function toRow(stored: StoredRow): TranscriptRow {
  return {
    id: stored.id,
    eventType: stored.event_type,
    occurredAtMs: stored.started_at,
    content: typeof stored.content === 'string' ? stored.content : null,
    expired: stored.content_expired_at !== null,
    attributes: parseBag(stored.attributes),
    findings: [],
  };
}

// A root carries the display id of its harness, and a bare root carries neither.
function sourceToolOf(attributes: unknown): SourceToolType | null {
  const bag = parseBag(attributes);
  const recorded = SourceTool.safeParse(bag.source_tool);
  if (recorded.success) return recorded.data;
  const tool = Object.entries(TOOL_TO_HARNESS).find(([, harness]) => harness === bag.harness)?.[0];
  const mapped = SourceTool.safeParse(tool);
  return mapped.success ? mapped.data : null;
}

function stepsOf(turn: TranscriptTurn): TranscriptStep[] {
  return turn.opener === null ? turn.steps : [turn.opener, ...turn.steps];
}

interface Cut {
  /** The rows of the steps the page keeps. */
  rows: TranscriptRow[];
  next: Position | null;
  /** The page ends inside a turn. */
  splitsTurn: boolean;
}

function cutPage(rows: readonly TranscriptRow[], turns: TranscriptTurn[], limit: number): Cut {
  const byId = new Map(rows.map((row) => [row.id, row]));
  const steps = turns.slice(0, limit).flatMap(stepsOf);
  const next = steps[TRANSCRIPT_PAGE_STEPS] ?? turns[limit]?.opener ?? null;
  const at = next === null ? undefined : byId.get(next.id);
  return {
    rows: steps
      .slice(0, TRANSCRIPT_PAGE_STEPS)
      .flatMap((step) => step.sourceEventIds)
      .flatMap((id) => byId.get(id) ?? []),
    next: at === undefined ? null : { startedAtMs: at.occurredAtMs, id: at.id },
    splitsTurn: next !== null && next.kind !== 'user',
  };
}

function textOf(row: TranscriptRow, name: string): string | null {
  const value = row.attributes[name];
  return typeof value === 'string' && value.trim() !== '' ? value : null;
}

// A capture's text is its body; any other row may keep it in its attributes.
function recordedText(row: TranscriptRow): string | null {
  if (row.content !== null || CAPTURE_TYPES.has(row.eventType)) return row.content;
  return textOf(row, 'detail') ?? textOf(row, 'target');
}

export class SqliteTranscriptRepository implements TranscriptReadPort {
  constructor(private readonly db: DatabaseSync) {}

  getTranscript(
    sessionId: string,
    q: { cursor?: string | undefined; limit?: number | undefined },
  ): Promise<TranscriptPage | null> {
    const root = getRow<{ attributes: unknown }>(
      this.db.prepare(
        `SELECT attributes FROM audit_events WHERE id = ? AND event_type = 'session'`,
      ),
      [sessionId],
    );
    if (root === undefined) return Promise.resolve(null);

    const limit = clampTurns(q.limit);
    const opts = { sourceTool: sourceToolOf(root.attributes), textHeld: true };
    const cursor = q.cursor === undefined ? null : decodeCursor(q.cursor);
    const from = {
      session: sessionId,
      fromMs: (cursor ?? FIRST).startedAtMs,
      fromId: (cursor ?? FIRST).id,
    };

    // Only the assembler knows which prompts open a turn. The window ends at the
    // first that opens one turn too many; when the prompts read here open fewer,
    // the step limit ends the page first.
    const prompts = allRows<StoredRow>(this.db.prepare(PROMPTS_SQL), { ...from, take: PAGE_FETCH });
    const openers = assembleTranscript(prompts.map(toRow), opts).filter((t) => t.opener !== null);
    const end = prompts.find((row) => row.id === openers[limit]?.id);
    const to = end === undefined ? END : { startedAtMs: end.started_at, id: end.id };

    const rows = allRows<StoredRow>(this.db.prepare(ROWS_SQL), {
      ...from,
      toMs: to.startedAtMs,
      toId: to.id,
      blanks: BLANKS,
    }).map(toRow);
    // Placing the steps needs no text but a prompt's, which says who it is from.
    const placed = assembleTranscript(
      rows.map((row) => (row.eventType === 'prompt' ? row : { ...row, content: null })),
      opts,
    );
    const cut = cutPage(rows, placed, limit);

    this.attachFindings(cut.rows);
    const turns = assembleTranscript(cut.rows, opts);
    const last = turns.length - 1;
    const next = cut.next ?? (end === undefined ? null : to);
    return Promise.resolve({
      turns: turns.map((turn, index) => ({
        ...turn,
        continued:
          (index === 0 && cursor !== null && turn.opener === null) ||
          (index === last && cut.splitsTurn),
      })),
      nextCursor: next === null ? null : encodeCursor(next),
    });
  }

  getEventText(
    sessionId: string,
    eventId: string,
  ): Promise<{ text: string | null; absence: TranscriptPart['absence'] } | null> {
    const stored = getRow<StoredRow>(
      this.db.prepare(
        `SELECT ${ROW_COLUMNS}
           FROM audit_events e
          WHERE e.id = :event AND e.event_type IN (${ROW_TYPES_SQL})
            AND (e.root_session_id = :session
                 OR (e.id = :session AND e.event_type = 'session'))`,
      ),
      { event: eventId, session: sessionId },
    );
    if (stored === undefined) return Promise.resolve(null);
    const row = toRow(stored);
    if (row.expired) return Promise.resolve({ text: null, absence: 'expired' });
    const text = recordedText(row);
    // A refused scan stores '' for a text nobody read.
    const unread = text === '' && textOf(row, 'scan_incomplete') !== null;
    return Promise.resolve(
      text === null || unread ? { text: null, absence: 'not_recorded' } : { text, absence: null },
    );
  }

  private attachFindings(rows: readonly TranscriptRow[]): void {
    if (rows.length === 0) return;
    const byId = new Map(rows.map((row) => [row.id, row]));
    const found = allRows<StoredFinding>(this.db.prepare(FINDINGS_SQL), {
      ids: JSON.stringify([...byId.keys()]),
    });
    for (const f of found) {
      const severity = Severity.safeParse(f.severity);
      const action = ActionTaken.safeParse(f.action_taken);
      // A value outside the contract cannot be shown or ranked.
      if (!severity.success || !action.success) continue;
      byId.get(f.audit_event_id)?.findings.push({
        findingId: f.id,
        ruleId: f.rule_id,
        name: f.name,
        severity: severity.data,
        action: action.data,
        maskedMatch: f.masked_match,
      });
    }
  }
}
