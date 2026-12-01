import type { MatchResult, ShieldedSpan } from '@akasecurity/detections';
import {
  MAX_MATCHES_PER_RULE,
  MAX_REGEX_INPUT_LENGTH,
  redact,
  scan,
  shieldPointers,
} from '@akasecurity/detections';
import { bundledMaskingRules } from '@akasecurity/plugin-sdk';
import type { DetectionCategory, Rule } from '@akasecurity/schema';

export const TRANSCRIPT_MASKED_CATEGORIES: readonly DetectionCategory[] = [
  'secret',
  'pii',
  'phi',
  'financial',
];

const BLANKET = '[REDACTED]';
const CHUNK_LENGTH = 40_000;
const CHUNK_OVERLAP = 20_000;

let maskingRules: Rule[] | undefined;

function rulesForMasking(): Rule[] | null {
  if (maskingRules !== undefined) return maskingRules;
  const bundled = bundledMaskingRules();
  if (bundled === null) return null;
  const filtered = bundled.filter((rule) => TRANSCRIPT_MASKED_CATEGORIES.includes(rule.category));
  if (filtered.length === 0) return null;
  maskingRules = filtered;
  return maskingRules;
}

function isHighSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code: number): boolean {
  return code >= 0xdc00 && code <= 0xdfff;
}

interface Pass {
  chunk: number;
  whole: number;
  backstop: boolean;
}

// The small pass keeps a rule under its match ceiling; the large pass keeps a
// value that needs its head, and runs from that head, in one scan.
const SMALL_PASS: Pass = { chunk: CHUNK_LENGTH, whole: CHUNK_LENGTH, backstop: true };
const LARGE_PASS: Pass = {
  chunk: MAX_REGEX_INPUT_LENGTH - CHUNK_OVERLAP,
  whole: MAX_REGEX_INPUT_LENGTH,
  backstop: false,
};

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
    let next = end - CHUNK_OVERLAP;
    if (isLowSurrogate(text.charCodeAt(next))) next -= 1;
    start = next;
  }
}

const HEX_DIGIT = /[0-9a-fA-F]/;

function scanPass(text: string, rules: Rule[], pass: Pass, found: MatchResult[]): boolean {
  const scanFrom = (from: number, to: number): boolean => {
    const matches = scan(from === 0 && to === text.length ? text : text.slice(from, to), rules);
    if (pass.backstop) {
      const perRule = new Map<string, number>();
      for (const m of matches) {
        const count = (perRule.get(m.ruleId) ?? 0) + 1;
        if (count >= MAX_MATCHES_PER_RULE) return false;
        perRule.set(m.ruleId, count);
      }
    }
    for (const m of matches) {
      found.push({ ...m, span: { start: m.span.start + from, end: m.span.end + from } });
    }
    return true;
  };
  for (const [start, end] of chunkRanges(text, pass)) {
    if (!scanFrom(start, end)) return false;
    // A hex run decodes in pairs from its first digit, so a chunk that opens
    // inside one is read from both nibble alignments.
    if (start > 0 && HEX_DIGIT.test(text.charAt(start)) && !scanFrom(start + 1, end)) return false;
  }
  return true;
}

// The ceiling backstop applies to the small pass only: the large pass sees up
// to 200,000 characters at once and may legitimately hit it where the small
// chunks do not.
function scanChunked(text: string, rules: Rule[]): MatchResult[] | null {
  const found: MatchResult[] = [];
  if (!scanPass(text, rules, SMALL_PASS, found)) return null;
  if (text.length > CHUNK_LENGTH) scanPass(text, rules, LARGE_PASS, found);
  return found;
}

// A blank gap ends a value that runs into a pointer (a connection string's
// password, a key line); filler of the same length keeps it one value.
function fillSpans(text: string, spans: ShieldedSpan[]): string {
  let out = '';
  let at = 0;
  for (const s of spans) {
    out += text.slice(at, s.start) + 'x'.repeat(s.end - s.start);
    at = s.end;
  }
  return out + text.slice(at);
}

function clipToUnshielded(findings: MatchResult[], shielded: ShieldedSpan[]): MatchResult[] {
  if (shielded.length === 0) return findings;
  const sorted = [...shielded].sort((a, b) => a.start - b.start);
  const out: MatchResult[] = [];
  for (const finding of findings) {
    let from = finding.span.start;
    const to = finding.span.end;
    for (const s of sorted) {
      if (s.end <= from || s.start >= to) continue;
      if (s.start > from) out.push({ ...finding, span: { start: from, end: s.start } });
      from = Math.max(from, s.end);
    }
    if (from < to) out.push({ ...finding, span: { start: from, end: to } });
  }
  return out;
}

/** Fail-secure: a scan that cannot run returns a blanket marker, never the text. */
export function transcriptMask(text: string): string {
  if (text === '') return text;
  try {
    const rules = rulesForMasking();
    if (rules === null) return BLANKET;
    const shielded = shieldPointers(text);
    const matches = scanChunked(shielded.text, rules);
    if (matches === null) return BLANKET;
    if (shielded.spans.length > 0) {
      const joined = scanChunked(fillSpans(text, shielded.spans), rules);
      if (joined === null) return BLANKET;
      matches.push(...joined);
    }
    const findings = clipToUnshielded(
      matches.filter((f) => TRANSCRIPT_MASKED_CATEGORIES.includes(f.category)),
      shielded.spans,
    );
    return redact(text, findings);
  } catch {
    return BLANKET;
  }
}
