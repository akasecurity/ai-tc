import { epochMillisToIso } from '../time.ts';
import { CaptureOrigin, EventKind } from '../zod/event.ts';
import type { ActionTaken, Severity } from '../zod/finding.ts';
import { type SourceTool, WebSourceTool } from '../zod/harness-map.ts';
import type {
  TranscriptAbsence,
  TranscriptFinding,
  TranscriptPart,
  TranscriptStep,
  TranscriptStepKind,
  TranscriptTurn,
} from '../zod/transcript.ts';
import { type PromptOrigin, promptOrigin } from './prompt-origin.ts';

/** The most UTF-16 units of text one part carries. */
export const TRANSCRIPT_PART_MAX = 4096;

/** The event types a transcript is read from. */
export const TRANSCRIPT_ROW_TYPES: readonly string[] = [
  'session',
  'prompt',
  'response',
  'tool_call',
  'tool_use',
  'code_change',
  'hook',
  'detection',
  'share',
  'permission',
  'commit',
  'git_commit',
  'model_refusal',
  'error',
  'active',
];

export interface TranscriptRow {
  id: string;
  eventType: string;
  occurredAtMs: number;
  content: string | null;
  expired: boolean;
  attributes: Record<string, unknown>;
  findings: (TranscriptFinding & { maskedMatch: string })[];
  /** Who a prompt is from and the parts it is shown as. */
  prompt?: PromptOrigin;
}

export interface TranscriptAssembleOptions {
  sourceTool: SourceTool | null;
  /** False for a store that keeps no capture text. */
  textHeld: boolean;
}

// Strongest first.
const ACTION_ORDER: readonly ActionTaken[] = ['block', 'redact', 'warn', 'log', 'allow'];
const SEVERITY_ORDER: readonly Severity[] = ['critical', 'high', 'medium', 'low'];

const CAPTURE_TYPES: ReadonlySet<string> = new Set(EventKind.options);

const KIND_OF_ORIGIN: Record<CaptureOrigin, TranscriptStepKind> = {
  user: 'user',
  context: 'context',
  subagent: 'subagent_report',
  assistant: 'assistant',
  tool_output: 'tool',
};

// Excluding `[` keeps the scan linear on text that repeats an unclosed token
// head; no token holds a bracket.
const MASK_MARKER = /\[REDACTED:[A-Z_]+\]|\[\[aka:[^\][]*\]\]/g;

// The character after `@@` tells a hunk header from a `@@name` variable.
const HUNK_HEADER = /^@@(?:[ \t]|$)/m;

function attribute(row: TranscriptRow, name: string): unknown {
  const bag: unknown = row.attributes;
  return typeof bag === 'object' && bag !== null
    ? (bag as Record<string, unknown>)[name]
    : undefined;
}

function textAttribute(row: TranscriptRow, ...names: string[]): string | null {
  for (const name of names) {
    const value = attribute(row, name);
    if (typeof value === 'string' && value.trim() !== '') return value;
  }
  return null;
}

function firstText(rows: readonly TranscriptRow[], ...names: string[]): string | null {
  for (const row of rows) {
    const value = textAttribute(row, ...names);
    if (value !== null) return value;
  }
  return null;
}

function capturedOrigin(row: TranscriptRow): CaptureOrigin | null {
  const parsed = CaptureOrigin.safeParse(attribute(row, 'origin'));
  return parsed.success ? parsed.data : null;
}

function promptKind(row: TranscriptRow, sourceTool: SourceTool | null): TranscriptStepKind {
  const origin = capturedOrigin(row);
  if (origin !== null) return KIND_OF_ORIGIN[origin];
  if (row.prompt !== undefined) return row.prompt.origin;
  return row.content === null ? 'user' : promptOrigin(row.content, sourceTool).origin;
}

function responseKind(row: TranscriptRow, sourceTool: SourceTool | null): TranscriptStepKind {
  const origin = capturedOrigin(row);
  if (origin !== null) return KIND_OF_ORIGIN[origin];
  if (textAttribute(row, 'tool_name', 'tool_use_id') !== null) return 'tool';
  return WebSourceTool.safeParse(sourceTool).success ? 'assistant' : 'other';
}

function rowKind(row: TranscriptRow, sourceTool: SourceTool | null): TranscriptStepKind {
  switch (row.eventType) {
    case 'prompt':
      return promptKind(row, sourceTool);
    case 'response':
      return responseKind(row, sourceTool);
    case 'tool_call':
    case 'tool_use':
      return 'tool';
    case 'code_change':
      return 'edit';
    case 'commit':
    case 'git_commit':
      return 'commit';
    case 'model_refusal':
      return 'refusal';
    default:
      return 'other';
  }
}

function cut(text: string): string {
  if (text.length <= TRANSCRIPT_PART_MAX) return text;
  const splitsPair = /^[\uD800-\uDBFF][\uDC00-\uDFFF]$/.test(
    text.slice(TRANSCRIPT_PART_MAX - 1, TRANSCRIPT_PART_MAX + 1),
  );
  return text.slice(0, splitsPair ? TRANSCRIPT_PART_MAX - 1 : TRANSCRIPT_PART_MAX);
}

function absentPart(
  eventId: string,
  role: TranscriptPart['role'],
  absence: TranscriptAbsence,
  textIndex = 0,
): TranscriptPart {
  return {
    eventId,
    role,
    text: null,
    absence,
    truncatedFrom: null,
    label: null,
    format: 'text',
    textIndex,
  };
}

function textPart(
  eventId: string,
  role: TranscriptPart['role'],
  text: string,
  over: Partial<Pick<TranscriptPart, 'label' | 'format' | 'textIndex'>> = {},
): TranscriptPart {
  return {
    eventId,
    role,
    text: cut(text),
    absence: null,
    truncatedFrom: text.length > TRANSCRIPT_PART_MAX ? text.length : null,
    label: null,
    format: 'text',
    textIndex: 0,
    ...over,
  };
}

function valuePart(eventId: string, value: string | null, textIndex: number): TranscriptPart {
  return value === null
    ? absentPart(eventId, 'input', 'not_recorded', textIndex)
    : textPart(eventId, 'input', value, { textIndex });
}

// Why a capture has no text to show, or null when it has. A refused scan stores '' for a text
// nobody read, so its empty body is not the capture's own.
function captureAbsence(row: TranscriptRow, textHeld: boolean): TranscriptAbsence | null {
  if (!textHeld) return 'not_held';
  if (row.expired) return 'expired';
  if (row.content === null) return 'not_recorded';
  if (row.content === '' && textAttribute(row, 'scan_incomplete') !== null) return 'not_recorded';
  return null;
}

function isPatch(text: string): boolean {
  return text.startsWith('*** Begin Patch') || HUNK_HEADER.test(text);
}

function promptParts(
  row: TranscriptRow,
  text: string,
  opts: TranscriptAssembleOptions,
): TranscriptPart[] {
  if (capturedOrigin(row) === null) {
    const { origin, contextText, typedText } = row.prompt ?? promptOrigin(text, opts.sourceTool);
    if (origin === 'user' && contextText !== null) {
      return [
        textPart(row.id, 'input', contextText, { label: 'context' }),
        textPart(row.id, 'input', typedText, { textIndex: 1 }),
      ];
    }
  }
  return [textPart(row.id, 'input', text)];
}

function captureParts(
  row: TranscriptRow,
  kind: TranscriptStepKind,
  opts: TranscriptAssembleOptions,
): TranscriptPart[] {
  const injected = kind === 'user' || kind === 'context' || kind === 'subagent_report';
  const role = row.eventType === 'response' && !injected ? 'output' : 'input';
  const absence = captureAbsence(row, opts.textHeld);
  if (absence !== null) return [absentPart(row.id, role, absence)];
  const text = row.content ?? '';
  if (row.eventType === 'prompt') return promptParts(row, text, opts);
  const patch = row.eventType === 'code_change' && isPatch(text);
  return [textPart(row.id, role, text, { format: patch ? 'patch' : 'text' })];
}

function recordParts(row: TranscriptRow): TranscriptPart[] {
  if (row.eventType === 'git_commit') {
    return [
      valuePart(row.id, textAttribute(row, 'commit'), 0),
      valuePart(row.id, textAttribute(row, 'kind'), 1),
    ];
  }
  if (row.eventType === 'model_refusal') {
    return [
      valuePart(row.id, textAttribute(row, 'model'), 0),
      valuePart(row.id, textAttribute(row, 'refusal_seam'), 1),
    ];
  }
  const parts: TranscriptPart[] = [];
  if (row.expired) parts.push(absentPart(row.id, 'input', 'expired'));
  else if (row.content !== null) parts.push(textPart(row.id, 'input', row.content));
  const detail = textAttribute(row, 'detail', 'target');
  if (detail !== null) {
    parts.push(
      textPart(row.id, 'input', detail, {
        label: row.eventType === 'tool_call' ? 'target' : null,
        textIndex: 1,
      }),
    );
  }
  return parts;
}

interface StepRow {
  row: TranscriptRow;
  kind: TranscriptStepKind;
}

// Rows are grouped by call id among calls, edits and results only, so an id on
// any other row can never pull a prompt or a reply into a call.
function groupRows(rows: readonly TranscriptRow[], sourceTool: SourceTool | null): StepRow[][] {
  const groups: StepRow[][] = [];
  const byCall = new Map<string, StepRow[]>();
  for (const row of rows) {
    const kind = rowKind(row, sourceTool);
    const callId = kind === 'tool' || kind === 'edit' ? textAttribute(row, 'tool_use_id') : null;
    const open = callId === null ? undefined : byCall.get(callId);
    if (open !== undefined) {
      open.push({ row, kind });
      continue;
    }
    const group = [{ row, kind }];
    groups.push(group);
    if (callId !== null) byCall.set(callId, group);
  }
  return groups;
}

// One output per distinct text, in first-seen order. Texts match on everything
// outside their mask markers, and the copy with a one-way marker is kept.
function distinctOutputs(
  outputs: readonly StepRow[],
  opts: TranscriptAssembleOptions,
): TranscriptPart[] {
  const kept: StepRow[] = [];
  const seen = new Map<string, number>();
  for (const output of outputs) {
    const text = captureAbsence(output.row, opts.textHeld) === null ? output.row.content : null;
    const key = text?.replace(MASK_MARKER, '\u0000');
    const index = key === undefined ? undefined : seen.get(key);
    if (index === undefined) {
      if (key !== undefined) seen.set(key, kept.length);
      kept.push(output);
    } else if (
      text?.includes('[REDACTED:') === true &&
      kept[index]?.row.content?.includes('[REDACTED:') !== true
    ) {
      kept[index] = output;
    }
  }
  return kept.flatMap(({ row, kind }) => captureParts(row, kind, opts));
}

function stepParts(
  ordered: readonly StepRow[],
  anchor: TranscriptRow,
  opts: TranscriptAssembleOptions,
): TranscriptPart[] {
  const inputs: TranscriptPart[] = [];
  const results: StepRow[] = [];
  let isCall = false;
  for (const item of ordered) {
    const { row, kind } = item;
    if (row.eventType === 'response') results.push(item);
    else if (CAPTURE_TYPES.has(row.eventType)) inputs.push(...captureParts(row, kind, opts));
    else inputs.push(...recordParts(row));
    isCall ||= row.eventType === 'tool_call' || row.eventType === 'tool_use';
  }
  const outputs = distinctOutputs(results, opts);
  // `not_recorded` means no stored row was paired with this call. An output
  // stored without an id can still be a step of its own.
  if (outputs.length === 0 && isCall && textAttribute(anchor, 'tool_use_id') !== null) {
    outputs.push(absentPart(anchor.id, 'output', 'not_recorded', -1));
  }
  return [...inputs, ...outputs];
}

function strongest<T>(order: readonly T[], a: T, b: T): T {
  return order.indexOf(b) < order.indexOf(a) ? b : a;
}

function mergeFindings(rows: readonly TranscriptRow[]): TranscriptFinding[] {
  const merged = new Map<string, TranscriptFinding>();
  for (const { findingId, ruleId, name, severity, action, maskedMatch } of rows.flatMap(
    (row) => row.findings,
  )) {
    const key = JSON.stringify([ruleId, maskedMatch]);
    const next = { findingId, ruleId, name, severity, action };
    const held = merged.get(key);
    if (held === undefined) {
      merged.set(key, next);
      continue;
    }
    const lead = strongest(ACTION_ORDER, held.action, action) === held.action ? held : next;
    merged.set(key, { ...lead, severity: strongest(SEVERITY_ORDER, held.severity, severity) });
  }
  return [...merged.values()];
}

function callStatus(calls: readonly TranscriptRow[]): TranscriptStep['status'] {
  const values = calls.map((row) => attribute(row, 'is_error'));
  if (values.includes(true)) return 'error';
  return values.includes(false) ? 'ok' : 'unknown';
}

function hasException(row: TranscriptRow): boolean {
  const ids = attribute(row, 'exception_ids');
  return Array.isArray(ids) && ids.some((id) => typeof id === 'string' && id.trim() !== '');
}

function buildStep(
  group: readonly StepRow[],
  anchor: StepRow,
  opts: TranscriptAssembleOptions,
): TranscriptStep {
  const rows = group.map(({ row }) => row);
  const edits = rows.filter((row) => row.eventType === 'code_change');
  const calls = group.filter(({ row }) => row.eventType === 'tool_call');
  const callsFirst = [...calls, ...group.filter(({ row }) => row.eventType !== 'tool_call')];
  const callsFirstRows = callsFirst.map(({ row }) => row);
  return {
    id: anchor.row.id,
    occurredAt: epochMillisToIso(anchor.row.occurredAtMs),
    kind: edits.length > 0 ? 'edit' : anchor.kind,
    tool: firstText(callsFirstRows, 'tool_name', 'tool'),
    status: callStatus(calls.map(({ row }) => row)),
    filePath: firstText([...edits, ...callsFirstRows], 'file_path'),
    parts: stepParts(callsFirst, anchor.row, opts),
    findings: mergeFindings(rows),
    exceptionApplied: rows.some(hasException),
    sourceEventIds: rows.map((row) => row.id),
  };
}

function compareRows(a: TranscriptRow, b: TranscriptRow): number {
  if (a.occurredAtMs !== b.occurredAtMs) return a.occurredAtMs - b.occurredAtMs;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

interface Placed {
  step: TranscriptStep;
  anchor: TranscriptRow;
  toMs: number;
}

function buildTurn(placed: readonly Placed[], first: Placed): TranscriptTurn {
  const opener = first.step.kind === 'user' ? first.step : null;
  const steps = placed.map(({ step }) => step);
  return {
    id: first.step.id,
    startedAt: first.step.occurredAt,
    endedAt: epochMillisToIso(placed.reduce((ms, p) => Math.max(ms, p.toMs), first.toMs)),
    opener,
    steps: opener === null ? steps : steps.slice(1),
    findingCount: steps.reduce((count, step) => count + step.findings.length, 0),
    continued: false,
  };
}

/** Stored rows of one session, in any order, as the turns a person took. */
export function assembleTranscript(
  rows: readonly TranscriptRow[],
  opts: TranscriptAssembleOptions,
): TranscriptTurn[] {
  const placed: Placed[] = [];
  for (const group of groupRows([...rows].sort(compareRows), opts.sourceTool)) {
    const [first] = group;
    const last = group.at(-1);
    if (first === undefined || last === undefined) continue;
    const anchor = group.find(({ row }) => row.eventType === 'tool_call') ?? first;
    placed.push({
      step: buildStep(group, anchor, opts),
      anchor: anchor.row,
      toMs: last.row.occurredAtMs,
    });
  }
  placed.sort((a, b) => compareRows(a.anchor, b.anchor));

  const turns: Placed[][] = [];
  for (const item of placed) {
    const open = turns.at(-1);
    if (open === undefined || item.step.kind === 'user') turns.push([item]);
    else open.push(item);
  }
  return turns.flatMap((items) => {
    const [first] = items;
    return first === undefined ? [] : [buildTurn(items, first)];
  });
}
