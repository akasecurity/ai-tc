import * as z from 'zod';

import { ActionTaken, Severity } from './finding.ts';

export const TranscriptStepKind = z.enum([
  'user',
  'context',
  'subagent_report',
  'assistant',
  'tool',
  'edit',
  'commit',
  'refusal',
  'other',
]);
export type TranscriptStepKind = z.infer<typeof TranscriptStepKind>;

// Why a part has no text. `not_held` is a store that keeps no capture text at
// all, which says nothing about whether the text was recorded elsewhere.
export const TranscriptAbsence = z.enum(['not_recorded', 'expired', 'not_held']);
export type TranscriptAbsence = z.infer<typeof TranscriptAbsence>;

export const TranscriptPart = z.object({
  /**
   * The row the part was read from. An output no row holds has the id of its
   * step.
   */
  eventId: z.string(),
  role: z.enum(['input', 'output']),
  text: z.string().nullable(),
  absence: TranscriptAbsence.nullable(),
  /** The length of the whole text when `text` is only its start. */
  truncatedFrom: z.number().int().nonnegative().nullable(),
  /**
   * `context` marks the injected text that precedes what the person typed, and
   * `target` what a call row says the call acted on, as opposed to its captured
   * input.
   */
  label: z.enum(['context', 'target']).nullable(),
  format: z.enum(['text', 'patch']),
  /**
   * The place of the part's text among the texts its row shows: a row's body is
   * 0 and its detail or target 1, a commit's id and kind and a refusal's model
   * and seam are 0 and 1, and a prompt split into context and typed text is 0
   * and 1. An output no row holds is -1.
   */
  textIndex: z.number().int().min(-1),
});
export type TranscriptPart = z.infer<typeof TranscriptPart>;

export const TranscriptFinding = z.object({
  findingId: z.string(),
  ruleId: z.string(),
  name: z.string(),
  severity: Severity,
  action: ActionTaken,
});
export type TranscriptFinding = z.infer<typeof TranscriptFinding>;

export const TranscriptStep = z.object({
  id: z.string(),
  occurredAt: z.iso.datetime(),
  kind: TranscriptStepKind,
  tool: z.string().nullable(),
  status: z.enum(['ok', 'error', 'unknown']),
  filePath: z.string().nullable(),
  parts: z.array(TranscriptPart),
  findings: z.array(TranscriptFinding),
  /** An exception applied to some row of this step; it names no finding. */
  exceptionApplied: z.boolean(),
  sourceEventIds: z.array(z.string()),
});
export type TranscriptStep = z.infer<typeof TranscriptStep>;

export const TranscriptTurn = z.object({
  id: z.string(),
  startedAt: z.iso.datetime(),
  endedAt: z.iso.datetime(),
  /** The step that opens the turn. It is not repeated in `steps`. */
  opener: TranscriptStep.nullable(),
  steps: z.array(TranscriptStep),
  findingCount: z.number().int().nonnegative(),
  /** The turn runs past a page edge. */
  continued: z.boolean(),
});
export type TranscriptTurn = z.infer<typeof TranscriptTurn>;

export const TranscriptPage = z.object({
  turns: z.array(TranscriptTurn),
  nextCursor: z.string().nullable(),
});
export type TranscriptPage = z.infer<typeof TranscriptPage>;

/** The longest session or event id a transcript query takes. */
export const TRANSCRIPT_ID_MAX = 4096;

export const TranscriptPageQuery = z.object({
  sessionId: z.string().min(1).max(TRANSCRIPT_ID_MAX),
  /** Holds a row id, so it is longer than any id. */
  cursor: z
    .string()
    .max(2 * TRANSCRIPT_ID_MAX)
    .optional(),
});
export type TranscriptPageQuery = z.infer<typeof TranscriptPageQuery>;

export const TranscriptTextQuery = z.object({
  sessionId: z.string().min(1).max(TRANSCRIPT_ID_MAX),
  eventId: z.string().min(1).max(TRANSCRIPT_ID_MAX),
  /** The part's `textIndex`. Without it, the text that was cut, else the first. */
  textIndex: z.number().int().nonnegative().optional(),
});
export type TranscriptTextQuery = z.infer<typeof TranscriptTextQuery>;
