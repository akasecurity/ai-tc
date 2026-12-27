// Scanning for masking: every span the engine would report anywhere in a text,
// with vault pointers kept out of the scan and out of the result.
import type { DetectionCategory, Rule } from '@akasecurity/schema';

import { scan } from './engine.ts';
import { MAX_REGEX_INPUT_LENGTH } from './matchers/limits.ts';
import type { ShieldedSpan } from './pointer-shield.ts';
import { dropShieldedFindings, shieldPointers } from './pointer-shield.ts';
import type { MatchResult } from './types.ts';

/** Length of a chunk in the small pass, and the size up to which a text is scanned once. */
export const MASKING_CHUNK_LENGTH = 40_000;
/** Characters shared by consecutive chunks in both passes. */
export const MASKING_CHUNK_OVERLAP = 20_000;

/** Categories whose rules must never stop at their match ceiling unnoticed. */
export const CEILING_CHECKED_CATEGORIES: readonly DetectionCategory[] = [
  'secret',
  'pii',
  'phi',
  'financial',
];

export interface MaskingScan {
  /**
   * Every span to redact, pointer spans excluded. May overlap. Includes the
   * pieces of a match that a pointer split and matches cut short at a chunk
   * edge, which are masked but are not findings.
   */
  redactions: MatchResult[];
  /**
   * The findings to report: whole matches that touch no pointer and were not
   * cut short at a chunk edge, deduplicated. Each lies inside some span of
   * `redactions`.
   */
  findings: MatchResult[];
  /** The text with each pointer replaced by same-length blank filler. */
  shieldedText: string;
}

interface Hit {
  match: MatchResult;
  atEdge: boolean;
}

/** Thrown inside a scan to stop it when matches may have been lost. */
class CoverageLost extends Error {}

function isHighSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code: number): boolean {
  return code >= 0xdc00 && code <= 0xdfff;
}

function chunkRanges(text: string, chunk: number, whole: number): [number, number][] {
  const length = text.length;
  if (length <= whole) return [[0, length]];
  const ranges: [number, number][] = [];
  let start = 0;
  for (;;) {
    let end = Math.min(start + chunk, length);
    if (end < length && isHighSurrogate(text.charCodeAt(end - 1))) end -= 1;
    ranges.push([start, end]);
    if (end >= length) return ranges;
    let next = end - MASKING_CHUNK_OVERLAP;
    if (isLowSurrogate(text.charCodeAt(next))) next -= 1;
    start = next;
  }
}

function windowEnd(text: string, start: number): number {
  let end = Math.min(start + MAX_REGEX_INPUT_LENGTH, text.length);
  if (end < text.length && isHighSurrogate(text.charCodeAt(end - 1))) end -= 1;
  return end;
}

// Scans text[from, to) and returns its hits in `text` coordinates. With
// `checkCeiling`, throws CoverageLost when a checked rule's matcher stopped at
// its ceiling.
function scanRange(
  text: string,
  from: number,
  to: number,
  rules: Rule[],
  checkCeiling: boolean,
): Hit[] {
  const onMatchCeiling = checkCeiling
    ? (rule: Rule): void => {
        if (CEILING_CHECKED_CATEGORIES.includes(rule.category)) throw new CoverageLost();
      }
    : undefined;
  const input = from === 0 && to === text.length ? text : text.slice(from, to);
  return scan(input, rules, { onMatchCeiling }).map((m) => {
    const start = m.span.start + from;
    const end = m.span.end + from;
    return {
      match: { ...m, span: { start, end } },
      atEdge: (from > 0 && start <= from) || (to < text.length && end >= to),
    };
  });
}

// The small pass keeps every chunk short enough that no checked rule can
// reach its match ceiling, and fails when one does.
function smallPass(text: string, rules: Rule[], out: Hit[]): void {
  for (const [start, end] of chunkRanges(text, MASKING_CHUNK_LENGTH, MASKING_CHUNK_LENGTH)) {
    out.push(...scanRange(text, start, end, rules, true));
  }
}

// A match that ends this close to its window's end may have been cut short
// there, even when its last repetition stopped a little before the end.
const EDGE_SLACK = MASKING_CHUNK_OVERLAP / 2;

// The large pass finds matches longer than the overlap. A match that starts
// no later than the next window and may have been cut at this window's end is
// scanned again in a window that starts where it starts; one that may still be
// cut there is about as long as the regex input limit, and the scan fails. A
// hit at the start of a later window may be the tail of an earlier match, so it
// is left to the window before, which holds that match's start.
function largePass(text: string, rules: Rule[], out: Hit[]): void {
  const restarts = new Map<number, Set<string>>();
  for (const [start, end] of chunkRanges(
    text,
    MAX_REGEX_INPUT_LENGTH - MASKING_CHUNK_OVERLAP,
    MAX_REGEX_INPUT_LENGTH,
  )) {
    for (const hit of scanRange(text, start, end, rules, false)) {
      out.push(hit);
      const { span, ruleId } = hit.match;
      const cut = end < text.length && span.end > end - EDGE_SLACK;
      const tail = start > 0 && span.start === start;
      if (cut && !tail && span.start <= end - MASKING_CHUNK_OVERLAP) {
        const ids = restarts.get(span.start) ?? new Set<string>();
        ids.add(ruleId);
        restarts.set(span.start, ids);
      }
    }
  }
  for (const [start, ids] of restarts) {
    const end = windowEnd(text, start);
    for (const hit of scanRange(text, start, end, rules, false)) {
      const { span, ruleId } = hit.match;
      const restarted = span.start === start && ids.has(ruleId);
      if (restarted && end < text.length && span.end > end - EDGE_SLACK) {
        throw new CoverageLost();
      }
      out.push(restarted ? { match: hit.match, atEdge: false } : hit);
    }
  }
}

function scanChunked(text: string, rules: Rule[], out: Hit[]): void {
  smallPass(text, rules, out);
  if (text.length > MASKING_CHUNK_LENGTH) largePass(text, rules, out);
}

function fillSpans(text: string, spans: ShieldedSpan[]): string {
  let out = '';
  let at = 0;
  for (const s of spans) {
    out += text.slice(at, s.start) + 'x'.repeat(s.end - s.start);
    at = s.end;
  }
  return out + text.slice(at);
}

// Index of the first span in `sorted` whose end is past `at`.
function firstEndingAfter(sorted: ShieldedSpan[], at: number): number {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if ((sorted[mid]?.end ?? 0) <= at) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/**
 * Cuts each finding to its parts outside the shielded spans, which must not
 * overlap. A finding wholly inside one is dropped; a piece other than the
 * whole finding takes its text as `rawMatch`, and a finding that touches no
 * span is returned as it is.
 */
export function clipShieldedFindings<T extends MatchResult>(
  findings: T[],
  spans: ShieldedSpan[],
  text: string,
): T[] {
  if (spans.length === 0) return findings;
  const sorted = [...spans].sort((a, b) => a.start - b.start);
  const out: T[] = [];
  const piece = (finding: T, start: number, end: number): T => ({
    ...finding,
    span: { start, end },
    rawMatch: text.slice(start, end),
  });
  for (const finding of findings) {
    const { start, end } = finding.span;
    let from = start;
    let touched = false;
    for (let i = firstEndingAfter(sorted, start); i < sorted.length; i++) {
      const s = sorted[i];
      if (s === undefined || s.start >= end) break;
      touched = true;
      if (s.start > from) out.push(piece(finding, from, s.start));
      from = Math.max(from, s.end);
    }
    if (!touched) out.push(finding);
    else if (from < end) out.push(piece(finding, from, end));
  }
  return out;
}

// Drops exact duplicates and any finding whose span lies inside another
// finding of the same rule.
function dedupe(findings: MatchResult[]): MatchResult[] {
  const sorted = [...findings].sort(
    (a, b) =>
      a.ruleId.localeCompare(b.ruleId) || a.span.start - b.span.start || b.span.end - a.span.end,
  );
  const out: MatchResult[] = [];
  let last: MatchResult | undefined;
  for (const f of sorted) {
    if (last?.ruleId === f.ruleId && f.span.end <= last.span.end) continue;
    out.push(f);
    last = f;
  }
  return out.sort((a, b) => a.span.start - b.span.start || a.span.end - b.span.end);
}

/**
 * Scans `text` with `rules` for masking. A text over
 * {@link MASKING_CHUNK_LENGTH} characters is scanned in overlapping chunks of
 * that length and again in overlapping windows of up to the regex input limit,
 * so no match shorter than about the regex input limit falls outside a rule's
 * input window, and no part of the text lies past a checked rule's match
 * ceiling. Vault pointers are blanked for one scan and replaced by filler of
 * the same length for a second, and every span is clipped to the text outside
 * them.
 *
 * Returns null when a rule in {@link CEILING_CHECKED_CATEGORIES} stops at its
 * match ceiling inside one short chunk, or a match is about as long as the
 * regex input limit, which means matches may be missing; the caller must then mask
 * the whole text. Throws when the engine throws.
 */
export function scanForMasking(text: string, rules: Rule[]): MaskingScan | null {
  const shielded = shieldPointers(text);
  const hits: Hit[] = [];
  try {
    scanChunked(shielded.text, rules, hits);
    if (shielded.spans.length > 0) scanChunked(fillSpans(text, shielded.spans), rules, hits);
  } catch (error) {
    if (error instanceof CoverageLost) return null;
    throw error;
  }
  const redactions = clipShieldedFindings(
    hits.map((h) => h.match),
    shielded.spans,
    text,
  );
  const whole = dropShieldedFindings(
    hits.filter((h) => !h.atEdge).map((h) => h.match),
    shielded.spans,
  );
  const scannedOnce = text.length <= MASKING_CHUNK_LENGTH && shielded.spans.length === 0;
  return {
    redactions,
    findings: scannedOnce ? whole : dedupe(whole),
    shieldedText: shielded.text,
  };
}
