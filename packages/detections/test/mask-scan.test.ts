import { existsSync, readFileSync } from 'node:fs';

import type { Rule } from '@akasecurity/schema';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import * as Engine from '../src/engine.ts';
import { redact } from '../src/engine.ts';
import {
  CEILING_CHECKED_CATEGORIES,
  clipShieldedFindings,
  MASKING_CHUNK_LENGTH,
  scanForMasking,
} from '../src/mask-scan.ts';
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

  it('returns null when a rule reaches its ceiling in a short chunk', () => {
    vi.mocked(Engine.scan).mockImplementation(saturated);
    expect(scanForMasking(`a ${SECRET}`, RULES)).toBeNull();
  });

  it('does not return null when a rule of another category saturates', () => {
    vi.mocked(Engine.scan).mockImplementation(() =>
      saturated().map((m) => ({ ...m, category: 'code_context' as const })),
    );
    expect(scanForMasking('localhost', RULES)).not.toBeNull();
  });

  it('does not return null for a rule only the large pass saturates', () => {
    vi.mocked(Engine.scan).mockImplementation((text) => (text.length > 100_000 ? saturated() : []));
    expect(scanForMasking(filler(150_000), RULES)).not.toBeNull();
  });

  it('scans every large window even after one saturates a rule', () => {
    let large = 0;
    vi.mocked(Engine.scan).mockImplementation((text) => {
      if (text.length <= 100_000) return [];
      large += 1;
      return large === 1 ? saturated() : [];
    });
    scanForMasking(filler(450_000), RULES);
    expect(large).toBe(3);
  });

  it('reports one finding for a value that several chunks see', () => {
    const text = `${filler(30_000)} ${SECRET} ${filler(300_000)}`;
    const result = scanForMasking(text, RULES);
    expect(result?.findings.filter((f) => f.ruleId === 'secrets/github-pat')).toHaveLength(1);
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
        const shortest = Math.min(...m.keywords.map((k) => k.length));
        if (shortest <= limit) tooShort.push(`${rule.id}: ${String(shortest)}`);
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
