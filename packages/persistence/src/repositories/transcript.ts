import type { DatabaseSync, SQLInputValue } from 'node:sqlite';

import type {
  PromptOrigin,
  SourceTool as SourceToolType,
  TranscriptAssembleOptions,
  TranscriptPage,
  TranscriptPart,
  TranscriptRow,
  TranscriptStep,
  TranscriptTurn,
} from '@akasecurity/schema';
import {
  ActionTaken,
  assembleTranscript,
  CaptureOrigin,
  EventKind,
  promptOrigin,
  Severity,
  SourceTool,
  TOOL_TO_HARNESS,
  TRANSCRIPT_PART_MAX,
  TRANSCRIPT_ROW_TYPES,
} from '@akasecurity/schema';

import { parseJsonObject } from '../internal/json.ts';
import { allRows, getRow, iterateRows } from '../internal/rows.ts';
import type { TranscriptMask, TranscriptReadPort } from '../ports.ts';

/** The most turns one page holds, and how many it holds by default. */
export const TRANSCRIPT_PAGE_TURNS = 20;
/** The most steps one page holds, counting the steps that open turns. */
export const TRANSCRIPT_PAGE_STEPS = 200;

// One row past a full page, which is the row the next page starts at.
const PAGE_FETCH = TRANSCRIPT_PAGE_STEPS + 1;

const CAPTURE_TYPES: ReadonlySet<string> = new Set(EventKind.options);

// Rows whose text is in their attributes alone.
const RECORD_TYPES: ReadonlySet<string> = new Set(['git_commit', 'model_refusal']);

// The attributes a step shows as text.
const SHOWN_ATTRIBUTES: readonly string[] = [
  'tool_name',
  'tool',
  'file_path',
  'detail',
  'target',
  'commit',
  'kind',
  'model',
  'refusal_seam',
];

const sqlList = (values: readonly string[]): string =>
  values.map((value) => `'${value}'`).join(', ');

const ROW_TYPES_SQL = sqlList(TRANSCRIPT_ROW_TYPES);

// The column takes any value and the driver throws on an integer past a double,
// so the instant is read as a number to show and as a literal to resume from.
const ROW_COLUMNS = `e.id, e.event_type, CAST(e.started_at AS REAL) AS at,
         quote(e.started_at) AS instant, e.content,
         e.content_expired_at IS NOT NULL AS expired, e.attributes`;

// The furthest instants a Date holds.
const MAX_DATE_MS = 8.64e15;

// What String.prototype.trim removes, so an id is blank here exactly when it is
// blank to the assembler.
const BLANKS =
  '\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff';

const FROM_SQL = `e.started_at >= :fromAt AND (e.started_at > :fromAt OR e.id >= :fromId)`;
const TO_SQL = ` AND e.started_at <= :toAt AND (e.started_at < :toAt OR e.id < :toId)`;

const SOURCE_TOOLS_SQL = sqlList(SourceTool.options);
const HARNESSES_SQL = sqlList(Object.values(TOOL_TO_HARNESS));

// The root, and the source tool of the session's first capture that has one when
// the root names none, as a root planted by a capture does not. It is read from
// the whole session, so every page is assembled for the same source. A bag is
// tested before it is read because reading one that is not JSON is an error.
const SESSION_SQL = `
  SELECT attributes,
         CASE WHEN CASE WHEN json_valid(audit_events.attributes)
                        THEN json_extract(audit_events.attributes, '$.source_tool') IN (${SOURCE_TOOLS_SQL})
                          OR json_extract(audit_events.attributes, '$.harness') IN (${HARNESSES_SQL})
                   END
              THEN NULL
              ELSE (
                SELECT json_extract(e.attributes, '$.source_tool')
                  FROM audit_events e INDEXED BY idx_audit_session
                 WHERE e.root_session_id = :session
                   AND e.event_type IN (${sqlList(EventKind.options)})
                   AND CASE WHEN json_valid(e.attributes)
                            THEN json_extract(e.attributes, '$.source_tool') IN (${SOURCE_TOOLS_SQL})
                       END
                 ORDER BY e.started_at, e.id
                 LIMIT 1
              ) END AS captured
    FROM audit_events
   WHERE id = :session AND event_type = 'session'`;

// The keys are picked and sorted first, so the text of a prompt is read only
// for one the caller reaches. A LIMIT keeps the subquery's order for the outer
// loop; an outer ORDER BY would sort the texts. Pinned: a store with no
// statistics prefers the event-type index, which is every prompt in the store.
const PROMPTS_SQL = `
  SELECT ${ROW_COLUMNS}
    FROM (
      SELECT e.id
        FROM audit_events e INDEXED BY idx_audit_session_prompt
       WHERE e.root_session_id = :session AND e.event_type = 'prompt' AND ${FROM_SQL}
       ORDER BY e.started_at, e.id
       LIMIT ${String(PAGE_FETCH)}
    ) page
    CROSS JOIN audit_events e ON e.id = page.id`;

// `calls` gives every row of the session that carries a call id the row its
// step is placed by: the first call of the id, else its first row. The assembler
// pairs on the same rule. `heads` are the steps of the page, seated in order,
// and the page is those rows plus the rest of their steps, wherever they lie.
//
// The seats alone decide which page a row is on and where the next one starts,
// so a row the assembler would pair otherwise is still on one page.
//
// calls is MATERIALIZED because two places read it and each would otherwise
// rank the session again; heads because both arms of the union read it.
const rowsSql = (to: string): string => `
  WITH calls AS MATERIALIZED (
    SELECT id,
           first_value(id) OVER (
             PARTITION BY call_id
             ORDER BY event_type <> 'tool_call', started_at, id
           ) AS head
      FROM (
        SELECT e.id, e.event_type, e.started_at,
               CASE WHEN json_valid(e.attributes)
                     AND json_type(e.attributes, '$.tool_use_id') = 'text'
                    THEN json_extract(e.attributes, '$.tool_use_id') END AS call_id,
               CASE WHEN e.event_type IN ('response', 'prompt') AND json_valid(e.attributes)
                    THEN json_extract(e.attributes, '$.origin') END AS origin
          FROM audit_events e INDEXED BY idx_audit_session
         WHERE e.root_session_id = :session AND e.id <> :session
           AND e.event_type IN ('tool_call', 'tool_use', 'code_change', 'response', 'prompt')
      )
     WHERE call_id IS NOT NULL AND trim(call_id, :blanks) <> ''
       AND CASE event_type
             WHEN 'prompt' THEN origin = 'tool_output'
             ELSE origin IS NULL OR origin NOT IN ('user', 'context', 'subagent', 'assistant')
           END
  ),
  heads AS MATERIALIZED (
    SELECT id, row_number() OVER (ORDER BY started_at, id) AS seat FROM (
      SELECT id, started_at FROM (
        SELECT e.id, e.started_at
          FROM audit_events e INDEXED BY idx_audit_session
         WHERE e.root_session_id = :session AND e.id <> :session
           AND e.event_type IN (${ROW_TYPES_SQL})
           AND ${FROM_SQL}${to}
           AND e.id NOT IN (SELECT id FROM calls WHERE id <> head)
         ORDER BY e.started_at, e.id
         LIMIT ${String(PAGE_FETCH)}
      )
      UNION ALL
      SELECT e.id, e.started_at
        FROM audit_events e
       WHERE e.id = :session AND e.event_type = 'session' AND ${FROM_SQL}${to}
       ORDER BY started_at, id
       LIMIT ${String(PAGE_FETCH)}
    )
  )
  SELECT page.seat, page.placed, ${ROW_COLUMNS}
    FROM (
      SELECT id, seat, 1 AS placed FROM heads
      UNION ALL
      SELECT c.id, h.seat, 0
        FROM calls c JOIN heads h ON h.id = c.head
       WHERE c.id <> c.head
    ) page
    CROSS JOIN audit_events e ON e.id = page.id`;

const ROWS_SQL = rowsSql(TO_SQL);
const ROWS_TO_END_SQL = rowsSql('');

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
  at: number;
  instant: string;
  content: unknown;
  expired: number;
  attributes: unknown;
}

interface PageRow extends StoredRow {
  /** The place of the row's step among the page's. */
  seat: number;
  /** 1 on the row the step is placed by. */
  placed: number;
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
  at: SQLInputValue;
  id: string;
}

const FIRST: Position = { at: -Infinity, id: '' };

// An instant as quote() spells it (integer, real, text, blob), then the id.
const CURSOR =
  /^(?:(-?\d{1,19})|(-?\d+\.\d+(?:e[+-]?\d+)?)|'((?:[^']|'')*)'|X'((?:[0-9A-F]{2})*)'):(.+)$/s;

const MAX_INTEGER = 2n ** 63n;

function encodeCursor(row: StoredRow): string {
  return Buffer.from(`${row.instant}:${row.id}`).toString('base64url');
}

// A cursor that does not decode restarts from the first page. One that does is
// a position, so it needs no row to stand at that position.
function decodeCursor(cursor: string): Position | null {
  return decodePosition(Buffer.from(cursor, 'base64url').toString('utf8'));
}

function decodePosition(text: string): Position | null {
  const [, integer, real, quoted, hex, id] = CURSOR.exec(text) ?? [];
  if (id === undefined) return null;
  if (real !== undefined) return { at: Number(real), id };
  if (quoted !== undefined) return { at: quoted.replaceAll("''", "'"), id };
  if (hex !== undefined) return { at: new Uint8Array(Buffer.from(hex, 'hex')), id };
  if (integer === undefined) return null;
  const at = BigInt(integer);
  return at < -MAX_INTEGER || at >= MAX_INTEGER ? null : { at, id };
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
    occurredAtMs: Math.min(Math.max(stored.at, -MAX_DATE_MS), MAX_DATE_MS),
    content: typeof stored.content === 'string' ? stored.content : null,
    expired: stored.expired === 1,
    attributes: parseBag(stored.attributes),
    findings: [],
  };
}

function maskRow(row: TranscriptRow, mask: TranscriptMask): TranscriptRow {
  const attributes = { ...row.attributes };
  for (const name of SHOWN_ATTRIBUTES) {
    const value = attributes[name];
    if (typeof value === 'string' && value.trim() !== '') attributes[name] = mask(value);
  }
  const { content } = row;
  return content === null || content === '' || row.expired
    ? { ...row, attributes }
    : { ...row, attributes, content: mask(content) };
}

// A prompt with no captured origin keeps the kind read from its stored text. Its
// parts are those of the masked text when that reads the same way, else the
// masked text is one part.
function shownPrompt(
  row: TranscriptRow,
  masked: TranscriptRow,
  sourceTool: SourceToolType | null,
): PromptOrigin | undefined {
  if (row.eventType !== 'prompt' || row.expired || !row.content || masked.content === null) {
    return undefined;
  }
  if (CaptureOrigin.safeParse(row.attributes.origin).success) return undefined;
  const stored = promptOrigin(row.content, sourceTool);
  const shown = promptOrigin(masked.content, sourceTool);
  const agrees =
    shown.origin === stored.origin &&
    (shown.contextText === null) === (stored.contextText === null);
  return agrees ? shown : { origin: stored.origin, contextText: null, typedText: masked.content };
}

function showRow(
  row: TranscriptRow,
  mask: TranscriptMask,
  sourceTool: SourceToolType | null,
): TranscriptRow {
  const masked = maskRow(row, mask);
  const prompt = shownPrompt(row, masked, sourceTool);
  return prompt === undefined ? masked : { ...masked, prompt };
}

interface StoredSession {
  attributes: unknown;
  /** The source tool its captures record, when the root has none. */
  captured: unknown;
}

// A root carries the display id of its harness, and a bare root carries neither.
function sourceToolOf(session: StoredSession): SourceToolType | null {
  const bag = parseBag(session.attributes);
  const tool = Object.entries(TOOL_TO_HARNESS).find(([, harness]) => harness === bag.harness)?.[0];
  for (const value of [bag.source_tool, tool, session.captured]) {
    const source = SourceTool.safeParse(value);
    if (source.success) return source.data;
  }
  return null;
}

function stepsOf(turn: TranscriptTurn): TranscriptStep[] {
  return turn.opener === null ? turn.steps : [turn.opener, ...turn.steps];
}

interface Cut {
  /** The rows of the steps the page keeps. */
  rows: TranscriptRow[];
  /** The row the next page starts at, when it is one that was read. */
  next: PageRow | null;
  /** The page ends inside a turn. */
  splitsTurn: boolean;
}

// Turns and steps are counted in seat order, and a page keeps whole seats and at
// least the first, so it ends strictly past where it began.
function cutPage(stored: readonly PageRow[], opts: TranscriptAssembleOptions, limit: number): Cut {
  const rows = stored.map(toRow);
  const seatOf = new Map(stored.map((row) => [row.id, row.seat]));
  // Placing the steps needs no text but a prompt's, which says who it is from.
  const steps = assembleTranscript(
    rows.map((row) => (row.eventType === 'prompt' ? row : { ...row, content: null })),
    opts,
  )
    .flatMap(stepsOf)
    .map((step) => ({
      step,
      seat: Math.min(...step.sourceEventIds.map((id) => seatOf.get(id) ?? PAGE_FETCH)),
    }))
    .sort((a, b) => a.seat - b.seat);

  let keep = TRANSCRIPT_PAGE_STEPS;
  let turns = 0;
  for (const [index, { step, seat }] of steps.entries()) {
    if (turns === 0 || step.kind === 'user') turns += 1;
    if (seat > 1 && (turns > limit || index >= TRANSCRIPT_PAGE_STEPS)) {
      keep = Math.min(keep, seat - 1);
      break;
    }
  }
  const next = stored.find((row) => row.placed === 1 && row.seat === keep + 1) ?? null;
  const after = steps.find(({ step }) => next !== null && step.sourceEventIds.includes(next.id));
  return {
    rows: rows.filter((row) => (seatOf.get(row.id) ?? 0) <= keep),
    next,
    splitsTurn: after !== undefined && after.step.kind !== 'user',
  };
}

function textOf(row: TranscriptRow, ...names: string[]): string | null {
  for (const name of names) {
    const value = row.attributes[name];
    if (typeof value === 'string' && value.trim() !== '') return value;
  }
  return null;
}

// The texts of a row in the order its step shows them.
function shownTexts(row: TranscriptRow): (string | null)[] {
  if (row.eventType === 'git_commit') return [textOf(row, 'commit'), textOf(row, 'kind')];
  if (row.eventType === 'model_refusal') return [textOf(row, 'model'), textOf(row, 'refusal_seam')];
  const body = row.expired ? null : row.content;
  if (!CAPTURE_TYPES.has(row.eventType)) return [body, textOf(row, 'detail', 'target')];
  // A refused scan stores '' for a text nobody read.
  return [body === '' && textOf(row, 'scan_incomplete') !== null ? null : body];
}

// The texts of a row in the order of its parts' `textIndex`, a prompt split as
// its page shows it.
function partTexts(row: TranscriptRow): (string | null)[] {
  const { prompt } = row;
  if (prompt?.origin === 'user' && prompt.contextText !== null) {
    return [prompt.contextText, prompt.typedText];
  }
  return shownTexts(row);
}

type EventText = { text: string | null; absence: TranscriptPart['absence'] } | null;

export class SqliteTranscriptRepository implements TranscriptReadPort {
  constructor(private readonly db: DatabaseSync) {}

  getTranscript(
    sessionId: string,
    q: { cursor?: string | undefined; limit?: number | undefined },
    mask: TranscriptMask,
  ): Promise<TranscriptPage | null> {
    const root = getRow<StoredSession>(this.db.prepare(SESSION_SQL), { session: sessionId });
    if (root === undefined) return Promise.resolve(null);

    const limit = clampTurns(q.limit);
    const opts = { sourceTool: sourceToolOf(root), textHeld: true };
    const cursor = q.cursor === undefined ? null : decodeCursor(q.cursor);
    const { at, id } = cursor ?? FIRST;
    const from = { session: sessionId, fromAt: at, fromId: id };

    const end = this.turnTooMany(from, opts, limit);
    const to = end === null ? null : decodePosition(`${end.instant}:${end.id}`);
    const until: Record<string, SQLInputValue> = to === null ? {} : { toAt: to.at, toId: to.id };
    const rows = allRows<PageRow>(this.db.prepare(to === null ? ROWS_TO_END_SQL : ROWS_SQL), {
      ...from,
      ...until,
      blanks: BLANKS,
    });
    const cut = cutPage(rows, opts, limit);

    const shown = cut.rows.map((row) => showRow(row, mask, opts.sourceTool));
    this.attachFindings(shown);
    const turns = assembleTranscript(shown, opts);
    const last = turns.length - 1;
    const next = cut.next ?? end;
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
    mask: TranscriptMask,
    textIndex?: number,
  ): Promise<EventText> {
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
    if (textIndex !== undefined) {
      return Promise.resolve(this.partText(sessionId, stored, mask, textIndex));
    }
    const row = maskRow(toRow(stored), mask);
    const texts = shownTexts(row);
    // The text asked for is the one that was cut, when one was.
    const cut = texts.find((text) => text !== null && text.length > TRANSCRIPT_PART_MAX);
    if (cut != null) return Promise.resolve({ text: cut, absence: null });
    if (row.expired && !RECORD_TYPES.has(row.eventType)) {
      return Promise.resolve({ text: null, absence: 'expired' });
    }
    const text = texts.find((shown) => shown !== null) ?? null;
    return Promise.resolve(
      text === null ? { text, absence: 'not_recorded' } : { text, absence: null },
    );
  }

  private partText(
    sessionId: string,
    stored: StoredRow,
    mask: TranscriptMask,
    textIndex: number,
  ): EventText {
    const root = getRow<StoredSession>(this.db.prepare(SESSION_SQL), { session: sessionId });
    const row = showRow(toRow(stored), mask, root === undefined ? null : sourceToolOf(root));
    const texts = partTexts(row);
    if (textIndex < 0 || textIndex >= texts.length) return null;
    const text = texts[textIndex] ?? null;
    if (text !== null) return { text, absence: null };
    const bodyExpired = textIndex === 0 && row.expired && !RECORD_TYPES.has(row.eventType);
    return { text: null, absence: bodyExpired ? 'expired' : 'not_recorded' };
  }

  // The prompt that opens one turn more than the page holds, where its window
  // ends. Only the assembler knows which prompts open a turn. Null when too few
  // of those read do, and then the step limit ends the page.
  private turnTooMany(
    from: { session: string; fromAt: SQLInputValue; fromId: string },
    opts: TranscriptAssembleOptions,
    limit: number,
  ): StoredRow | null {
    let openers = 0;
    for (const prompt of iterateRows<StoredRow>(this.db.prepare(PROMPTS_SQL), from)) {
      const [turn] = assembleTranscript([toRow(prompt)], opts);
      if (turn?.opener != null) openers += 1;
      if (openers > limit) return prompt;
    }
    return null;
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
