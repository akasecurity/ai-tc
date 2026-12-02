// Scanning for masking: every span the engine would report anywhere in a text,
// with vault pointers kept out of the scan and out of the result.
import type { DetectionCategory, Rule } from '@akasecurity/schema';

import { scan } from './engine.ts';
import { MAX_MATCHES_PER_RULE, MAX_REGEX_INPUT_LENGTH } from './matchers/limits.ts';
import type { ShieldedSpan } from './pointer-shield.ts';
import { shieldPointers } from './pointer-shield.ts';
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
  /** Every span to redact, pointer spans excluded. May overlap. */
  redactions: MatchResult[];
  /**
   * The findings to report: deduplicated, and without a match cut short at an
   * edge between two chunks. Each lies inside some span of `redactions`.
   */
  findings: MatchResult[];
  /** The text with each pointer replaced by same-length blank filler. */
  shieldedText: string;
}

interface Pass {
  chunk: number;
  whole: number;
  ceilingFails: boolean;
}

// The small pass keeps every chunk short enough that no rule can reach its
// match ceiling; the large pass finds matches longer than the overlap.
const SMALL_PASS: Pass = {
  chunk: MASKING_CHUNK_LENGTH,
  whole: MASKING_CHUNK_LENGTH,
  ceilingFails: true,
};
const LARGE_PASS: Pass = {
  chunk: MAX_REGEX_INPUT_LENGTH - MASKING_CHUNK_OVERLAP,
  whole: MAX_REGEX_INPUT_LENGTH,
  ceilingFails: false,
};

interface Hit {
  match: MatchResult;
  atEdge: boolean;
}

function isHighSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code: number): boolean {
  return code >= 0xdc00 && code <= 0xdfff;
}

function chunkRanges(text: string, pass: Pass): [number, number][] {
  const length = text.length;
  if (length <= pass.whole) return [[0, length]];
  const ranges: [number, number][] = [];
  let start = 0;
  for (;;) {
    let end = Math.min(start + pass.chunk, length);
    if (end < length && isHighSurrogate(text.charCodeAt(end - 1))) end -= 1;
    ranges.push([start, end]);
    if (end >= length) return ranges;
    let next = end - MASKING_CHUNK_OVERLAP;
    if (isLowSurrogate(text.charCodeAt(next))) next -= 1;
    start = next;
  }
}

// Returns false when a rule reached its match ceiling in a pass where that
// means matches may have been lost.
function scanPass(text: string, rules: Rule[], pass: Pass, out: Hit[]): boolean {
  const scanRange = (from: number, to: number): boolean => {
    const matches = scan(from === 0 && to === text.length ? text : text.slice(from, to), rules);
    if (pass.ceilingFails) {
      const perRule = new Map<string, number>();
      for (const m of matches) {
        if (!CEILING_CHECKED_CATEGORIES.includes(m.category)) continue;
        const count = (perRule.get(m.ruleId) ?? 0) + 1;
        if (count >= MAX_MATCHES_PER_RULE) return false;
        perRule.set(m.ruleId, count);
      }
    }
    for (const m of matches) {
      const start = m.span.start + from;
      const end = m.span.end + from;
      out.push({
        match: { ...m, span: { start, end } },
        atEdge: (from > 0 && start <= from) || (to < text.length && end >= to),
      });
    }
    return true;
  };
  return chunkRanges(text, pass).every(([start, end]) => scanRange(start, end));
}

function scanChunked(text: string, rules: Rule[], out: Hit[]): boolean {
  if (!scanPass(text, rules, SMALL_PASS, out)) return false;
  if (text.length > MASKING_CHUNK_LENGTH) scanPass(text, rules, LARGE_PASS, out);
  return true;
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

/**
 * Cuts each finding to its parts outside the shielded spans. A finding wholly
 * inside one is dropped; a piece other than the whole finding takes its text
 * as `rawMatch`.
 */
export function clipShieldedFindings<T extends MatchResult>(
  findings: T[],
  spans: ShieldedSpan[],
  text: string,
): T[] {
  if (spans.length === 0) return findings;
  const sorted = [...spans].sort((a, b) => a.start - b.start);
  const out: T[] = [];
  for (const finding of findings) {
    const { start, end } = finding.span;
    const pieces: [number, number][] = [];
    let from = start;
    for (const s of sorted) {
      if (s.end <= from || s.start >= end) continue;
      if (s.start > from) pieces.push([from, s.start]);
      from = Math.max(from, s.end);
    }
    if (from < end) pieces.push([from, end]);
    for (const [a, b] of pieces) {
      out.push(
        a === start && b === end
          ? finding
          : { ...finding, span: { start: a, end: b }, rawMatch: text.slice(a, b) },
      );
    }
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
 * so no part of it falls outside a rule's input window or past its match
 * ceiling. Vault pointers are blanked for one scan and replaced by filler of
 * the same length for a second, and every finding is clipped to the text
 * outside them.
 *
 * Returns null when a rule in {@link CEILING_CHECKED_CATEGORIES} reaches its
 * match ceiling inside one short chunk,
 * which means matches may be missing; the caller must then mask the whole
 * text. Throws when the engine throws.
 */
export function scanForMasking(text: string, rules: Rule[]): MaskingScan | null {
  const shielded = shieldPointers(text);
  const hits: Hit[] = [];
  if (!scanChunked(shielded.text, rules, hits)) return null;
  if (shielded.spans.length > 0) {
    if (!scanChunked(fillSpans(text, shielded.spans), rules, hits)) return null;
  }
  const redactions = clipShieldedFindings(
    hits.map((h) => h.match),
    shielded.spans,
    text,
  );
  const reportable = clipShieldedFindings(
    hits.filter((h) => !h.atEdge).map((h) => h.match),
    shielded.spans,
    text,
  );
  const scannedOnce = text.length <= MASKING_CHUNK_LENGTH && shielded.spans.length === 0;
  const findings = scannedOnce ? reportable : dedupe(reportable);
  return { redactions, findings, shieldedText: shielded.text };
}
