import { existsSync, readFileSync } from 'node:fs';

import type { Rule } from '@akasecurity/schema';
import { Rule as RuleSchema } from '@akasecurity/schema';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import * as Engine from '../src/engine.ts';
import { redact } from '../src/engine.ts';
import {
  CEILING_CHECKED_CATEGORIES,
  clipShieldedFindings,
  MASKING_CHUNK_LENGTH,
  scanForMasking,
} from '../src/mask-scan.ts';
import { KeywordMatcher } from '../src/matchers/keyword.ts';
import { MAX_MATCHES_PER_RULE } from '../src/matchers/limits.ts';
import type { MatchResult } from '../src/types.ts';
import { discoverBundledRuleFiles, fixturePath, loadRule } from './helpers/rules.ts';

vi.mock('../src/engine.ts', async (importActual) => {
  const actual = await importActual<typeof Engine>();
  return { ...actual, scan: vi.fn(actual.scan) };
});

const realScan = vi.mocked(Engine.scan).getMockImplementation();
if (realScan === undefined) throw new Error('no implementation');

beforeEach(() => {
  vi.mocked(Engine.scan).mockReset();
  vi.mocked(Engine.scan).mockImplementation(realScan);
});

const RULE_FILES = discoverBundledRuleFiles();
const RULES: Rule[] = RULE_FILES.map((f) => loadRule(f.packDirAbs, f.ruleFile));
const SECRET = ['ghp', '_', 'aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jK5'].join('');
const POINTER = `[[aka:secret:ABCDEFG.${'A'.repeat(26)}.${'B'.repeat(16)}]]`;
const FILLER = 'lorem ipsum dolor sit amet. ';
const filler = (n: number): string => FILLER.repeat(Math.ceil(n / FILLER.length)).slice(0, n);

const hit = (start: number, end: number, ruleId = 'r'): MatchResult => ({
  ruleId,
  category: 'secret',
  severity: 'high',
  span: { start, end },
  rawMatch: 'x'.repeat(end - start),
  confidence: 1,
});

const saturated = (): MatchResult[] =>
  Array.from({ length: MAX_MATCHES_PER_RULE }, (_, i) => hit(i, i + 1));

describe('clipShieldedFindings', () => {
  const text = 'aaaa[[ptr]]bbbb';
  const spans = [{ start: 4, end: 11 }];

  it('keeps the parts of a finding outside a shielded span', () => {
    const clipped = clipShieldedFindings([hit(0, 15)], spans, text);
    expect(clipped.map((f) => [f.span, f.rawMatch])).toEqual([
      [{ start: 0, end: 4 }, 'aaaa'],
      [{ start: 11, end: 15 }, 'bbbb'],
    ]);
  });

  it('drops a finding wholly inside a shielded span', () => {
    expect(clipShieldedFindings([hit(5, 9)], spans, text)).toEqual([]);
  });

  it('returns a finding that touches no span unchanged', () => {
    const f = hit(0, 3);
    expect(clipShieldedFindings([f], spans, text)[0]).toBe(f);
  });
});

describe('scanForMasking', () => {
  it('scans a text of the chunk length or less once', () => {
    scanForMasking(filler(MASKING_CHUNK_LENGTH), RULES);
    expect(Engine.scan).toHaveBeenCalledTimes(1);
  });

  it('scans a pointer-bearing text twice, once with blanks and once with filler', () => {
    const seen: string[] = [];
    vi.mocked(Engine.scan).mockImplementation((input) => {
      seen.push(input);
      return [];
    });
    const text = `use ${POINTER} now`;
    scanForMasking(text, RULES);
    expect(seen).toHaveLength(2);
    for (const input of seen) {
      expect(input).toHaveLength(text.length);
      expect(input).not.toContain('aka:');
    }
  });

  it('keeps the pointer text out of every span and finding', () => {
    const text = `${POINTER} ${SECRET}`;
    const result = scanForMasking(text, RULES);
    const out = redact(text, result?.redactions ?? []);
    expect(out).toContain(POINTER);
    expect(out).not.toContain(SECRET.slice(4));
    for (const f of result?.findings ?? []) expect(f.rawMatch).not.toContain('aka:');
  });

  const ruleOf = (category: Rule['category']): Rule => {
    const rule = RULES.find((r) => r.category === category);
    if (rule === undefined) throw new Error(`no ${category} rule`);
    return rule;
  };
  const saturating =
    (category: Rule['category'], when: (text: string) => boolean = () => true) =>
    (text: string, _rules?: Rule[], context?: Engine.ScanContext): MatchResult[] => {
      if (when(text)) context?.onMatchCeiling?.(ruleOf(category));
      return [];
    };

  it('returns null when a checked rule stops at its ceiling in a short chunk', () => {
    vi.mocked(Engine.scan).mockImplementation(saturating('secret'));
    expect(scanForMasking(`a ${SECRET}`, RULES)).toBeNull();
  });

  it('returns null when look-alikes that fail a validator stop a matcher', () => {
    const rule = RuleSchema.parse({
      specVersion: 1,
      id: 'test/luhn-digits',
      name: 'digits',
      category: 'financial',
      severity: 'high',
      matcher: { type: 'regex', pattern: '[0-9]{4}', flags: 'g' },
      postValidators: ['luhn'],
    });
    expect(Engine.scan('1'.repeat(40_000), [rule])).toEqual([]);
    expect(scanForMasking('1'.repeat(40_000), [rule])).toBeNull();
  });

  it('does not return null for many findings when no matcher stopped', () => {
    vi.mocked(Engine.scan).mockImplementation(saturated);
    expect(scanForMasking(`a ${SECRET}`, RULES)).not.toBeNull();
  });

  it('does not return null when a rule of another category saturates', () => {
    vi.mocked(Engine.scan).mockImplementation(saturating('code_context'));
    expect(scanForMasking('localhost', RULES)).not.toBeNull();
  });

  it('does not return null for a rule only the large pass saturates', () => {
    vi.mocked(Engine.scan).mockImplementation(saturating('secret', (t) => t.length > 100_000));
    expect(scanForMasking(filler(150_000), RULES)).not.toBeNull();
  });

  it('scans every large window after one stops a rule at its ceiling', () => {
    let large = 0;
    vi.mocked(Engine.scan).mockImplementation((text, _rules, context) => {
      if (text.length <= MASKING_CHUNK_LENGTH) return [];
      large += 1;
      if (large === 1) context?.onMatchCeiling?.(ruleOf('secret'));
      return [];
    });
    expect(scanForMasking(filler(450_000), RULES)).not.toBeNull();
    expect(large).toBe(3);
  });

  it('reports one finding for a value that several chunks see', () => {
    const text = `${filler(30_000)} ${SECRET} ${filler(300_000)}`;
    const result = scanForMasking(text, RULES);
    expect(result?.findings.filter((f) => f.ruleId === 'secrets/github-pat')).toHaveLength(1);
  });

  const keyBody = (lines: number): string[] =>
    Array.from(
      { length: lines },
      (_, i) => `${String(i).padStart(6, '0')}${'Qk9Lm2Np4R'.repeat(5)}`,
    );
  const PEM_BEGIN = ['-'.repeat(5), 'BEGIN RSA PRIVATE ', 'KEY', '-'.repeat(5)].join('');

  it('masks and reports a key that crosses the overlap between two large windows', () => {
    const body = keyBody(700);
    const block = [PEM_BEGIN, ...body].join('\n');
    const text = `${filler(150_000)}\n${block}\n\n${filler(300_000 - 150_001 - block.length)}`;
    const result = scanForMasking(text, RULES);
    const out = redact(text, result?.redactions ?? []);
    expect(body.filter((line) => out.includes(line))).toEqual([]);
    const reported = result?.findings.filter((f) => f.ruleId === 'secrets-infra/ssh-private-key');
    expect(reported?.map((f) => f.span)).toEqual([{ start: 150_001, end: 150_001 + block.length }]);
  });

  it.each([0, 160_000])('masks and reports a long key that starts at window start %i', (at) => {
    const body = keyBody(3_200);
    const block = [PEM_BEGIN, ...body].join('\n');
    const lead = at === 0 ? '' : `${filler(at - 1)}\n`;
    const text = `${lead}${block}\n\n${filler(500_000 - lead.length - block.length - 2)}`;
    expect(block.length).toBeGreaterThan(180_000);
    expect(block.length).toBeLessThan(190_000);
    const result = scanForMasking(text, RULES);
    const out = redact(text, result?.redactions ?? []);
    expect(body.filter((line) => out.includes(line))).toEqual([]);
    const reported = result?.findings.filter((f) => f.ruleId === 'secrets-infra/ssh-private-key');
    expect(reported?.map((f) => f.span)).toEqual([{ start: at, end: at + block.length }]);
  });

  it('masks a key at offset 0 that is about as long as the regex input limit whole', () => {
    const block = [PEM_BEGIN, ...keyBody(3_400)].join('\n');
    const text = `${block}\n\n${filler(300_000)}`;
    expect(block.length).toBeGreaterThan(190_000);
    expect(block.length).toBeLessThan(200_000);
    expect(scanForMasking(text, RULES)).toBeNull();
  });

  it('returns null for a match longer than the regex input limit', () => {
    const block = [PEM_BEGIN, ...keyBody(3_700)].join('\n');
    const text = `${filler(50_000)}\n${block}\n\n${filler(100_000)}`;
    expect(block.length).toBeGreaterThan(200_000);
    expect(scanForMasking(text, RULES)).toBeNull();
  });

  it('does not report a match cut short at a chunk start', () => {
    const value = 'Q'.repeat(30);
    vi.mocked(Engine.scan).mockImplementation((text) => {
      const at = text.indexOf(value);
      return at === 0 ? [hit(0, value.length)] : [];
    });
    const text = `${filler(20_000)}${value}${filler(30_000)}`;
    const result = scanForMasking(text, RULES);
    expect(result?.redactions).toHaveLength(1);
    expect(result?.findings).toEqual([]);
  });
});

describe('the bundled rules against the short-chunk match ceiling', () => {
  function fixtureTexts(index: number): string[] {
    const file = RULE_FILES[index];
    if (file === undefined) return [];
    const path = fixturePath(file.packDirAbs, file.ruleFile);
    if (!existsSync(path)) return [];
    const rows = JSON.parse(readFileSync(path, 'utf8')) as { text: string; shouldMatch: boolean }[];
    return rows.filter((r) => r.shouldMatch).map((r) => r.text);
  }

  it('has no rule whose shortest known match lets a chunk reach the ceiling', () => {
    const limit = MASKING_CHUNK_LENGTH / MAX_MATCHES_PER_RULE;
    const tooShort: string[] = [];
    for (const [index, rule] of RULES.entries()) {
      if (!CEILING_CHECKED_CATEGORIES.includes(rule.category)) continue;
      const m = rule.matcher;
      if (m.type === 'keyword') {
        // Densest keyword text: every keyword back to back, and the shortest
        // alone, repeated through a chunk; keywords share one ceiling.
        const shortest = m.keywords.reduce((a, b) => (b.length < a.length ? b : a));
        for (const unit of [m.keywords.join(''), m.keywords.join(' '), shortest]) {
          const chunk = unit.repeat(Math.ceil(MASKING_CHUNK_LENGTH / unit.length));
          const hits = new KeywordMatcher().match(chunk.slice(0, MASKING_CHUNK_LENGTH), rule);
          if (hits.length >= MAX_MATCHES_PER_RULE)
            tooShort.push(`${rule.id}: ${JSON.stringify(unit.slice(0, 40))}`);
        }
        continue;
      }
      const re = new RegExp(m.pattern, m.flags.includes('g') ? m.flags : `${m.flags}g`);
      for (const sample of [...(rule.examples ?? []), ...fixtureTexts(index)]) {
        for (const found of sample.matchAll(re)) {
          if (found[0].length > 0 && found[0].length <= limit) {
            tooShort.push(`${rule.id}: ${String(found[0].length)}`);
          }
        }
      }
    }
    expect(tooShort).toEqual([]);
  });
});
