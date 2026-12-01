import * as Detections from '@akasecurity/detections';
import * as PluginSdk from '@akasecurity/plugin-sdk';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { TRANSCRIPT_MASKED_CATEGORIES, transcriptMask } from '../src/transcript-mask.ts';

vi.mock('@akasecurity/plugin-sdk', async (importActual) => {
  const actual = await importActual<typeof PluginSdk>();
  return { ...actual, bundledMaskingRules: vi.fn(actual.bundledMaskingRules) };
});
vi.mock('@akasecurity/detections', async (importActual) => {
  const actual = await importActual<typeof Detections>();
  return { ...actual, scan: vi.fn(actual.scan) };
});

const AT = String.fromCharCode(64);
const SECRET = ['ghp', '_', 'aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jK5'].join('');
const SECRET_B = ['ghp', '_', 'Zy9xW7vU5tS3rQ1pO9nM7lK5jI3hG1fE9dC7'].join('');
const EMAIL = ['jane.doe', AT, 'acme-corp.com'].join('');
const POINTER = `[[aka:secret:ABCDEFG.${'A'.repeat(26)}.${'B'.repeat(16)}]]`;

function implementationOf<T>(impl: T | undefined): T {
  if (impl === undefined) throw new Error('no implementation');
  return impl;
}

const realBundled = implementationOf(
  vi.mocked(PluginSdk.bundledMaskingRules).getMockImplementation(),
);
const realScan = implementationOf(vi.mocked(Detections.scan).getMockImplementation());

beforeEach(() => {
  vi.mocked(PluginSdk.bundledMaskingRules).mockImplementation(realBundled);
  vi.mocked(Detections.scan).mockImplementation(realScan);
});

describe('transcriptMask', () => {
  it('masks the four sensitive categories', () => {
    const out = transcriptMask(`key ${SECRET} mail ${EMAIL}`);
    expect(out).not.toContain(SECRET);
    expect(out).not.toContain(EMAIL);
    expect(out).toMatch(/\[REDACTED:[A-Z_]+\]/);
  });

  it('leaves code context readable', () => {
    const text = 'edit /Users/someone/app/src/index.ts on http://localhost:3000';
    expect(transcriptMask(text)).toBe(text);
  });

  it('leaves a vault pointer and an earlier marker as they are', () => {
    const text = `${POINTER} and [REDACTED:SECRET]`;
    expect(transcriptMask(text)).toBe(text);
  });

  it('masks a value at the very start and the very end of the text', () => {
    expect(transcriptMask(SECRET)).not.toContain(SECRET);
    const out = transcriptMask(`${SECRET} middle ${EMAIL}`);
    expect(out).not.toContain(SECRET);
    expect(out).not.toContain(EMAIL);
    expect(out).toContain(' middle ');
  });

  it('masks every occurrence of a repeated value', () => {
    const out = transcriptMask(`${SECRET}, ${SECRET}; ${SECRET}\n${EMAIL} ${EMAIL}`);
    expect(out).not.toContain(SECRET);
    expect(out).not.toContain(EMAIL);
    expect(out.match(/\[REDACTED:SECRET\]/g)).toHaveLength(3);
  });

  it('masks overlapping findings as one region with nothing left over', () => {
    const hit = (start: number, end: number, rawMatch: string, category = 'secret') =>
      ({
        ruleId: 'r',
        category,
        severity: 'high',
        span: { start, end },
        rawMatch,
        confidence: 1,
      }) as unknown as Detections.MatchResult;
    const text = 'before ABCDEFGHIJ after';
    vi.mocked(Detections.scan).mockImplementation(() => [
      hit(7, 14, 'ABCDEFG'),
      hit(11, 17, 'EFGHIJ', 'pii'),
    ]);
    const out = transcriptMask(text);
    expect(out).toMatch(/^before \[REDACTED:[A-Z_]+\] after$/);
    expect(out).not.toContain('ABCDEFGHIJ');
    expect(out).not.toContain('HIJ');
  });

  it('masks two separated values in one text', () => {
    const out = transcriptMask(`${SECRET} ${SECRET_B}`);
    expect(out).not.toContain(SECRET.slice(4));
    expect(out).not.toContain(SECRET_B.slice(4));
  });

  it('returns an empty string for an empty string', () => {
    expect(transcriptMask('')).toBe('');
  });

  it('hides a pointer from the scan and drops a finding that touches it', () => {
    const text = `use ${POINTER} now`;
    const start = text.indexOf(POINTER);
    const seen: string[] = [];
    vi.mocked(Detections.scan).mockImplementation((input) => {
      seen.push(input);
      return [
        {
          ruleId: 'r',
          category: 'secret',
          severity: 'high',
          span: { start: start + 2, end: start + 12 },
          rawMatch: 'x',
          confidence: 1,
        } as unknown as Detections.MatchResult,
      ];
    });
    expect(transcriptMask(text)).toBe(text);
    expect(seen[0]).not.toContain('aka:');
    expect(seen[0]).toHaveLength(text.length);
  });

  it('masks a secret next to a pointer and keeps the pointer', () => {
    const out = transcriptMask(`${POINTER} ${SECRET}`);
    expect(out).toContain(POINTER);
    expect(out).not.toContain(SECRET);
  });

  it('applies only the four categories whatever else is registered', () => {
    const rules = realBundled();
    expect(rules).not.toBeNull();
    const other = (rules ?? []).filter((r) => !TRANSCRIPT_MASKED_CATEGORIES.includes(r.category));
    expect(other.length).toBeGreaterThan(0);
    transcriptMask('x');
    const passed = vi.mocked(Detections.scan).mock.calls.at(-1)?.[1] ?? [];
    expect(passed.length).toBeGreaterThan(0);
    for (const rule of passed) expect(TRANSCRIPT_MASKED_CATEGORIES).toContain(rule.category);
  });

  it('drops a finding in another category even if the scan returns one', () => {
    vi.mocked(Detections.scan).mockImplementation(() => [
      {
        ruleId: 'x',
        category: 'code_context',
        severity: 'low',
        span: { start: 0, end: 4 },
        rawMatch: 'edit',
        confidence: 1,
      } as unknown as Detections.MatchResult,
    ]);
    expect(transcriptMask('edit file')).toBe('edit file');
  });

  it('returns a blanket marker when a scan throws, and recovers on the next call', () => {
    vi.mocked(Detections.scan).mockImplementationOnce(() => {
      throw new Error('scan failed');
    });
    expect(transcriptMask(`key ${SECRET}`)).toBe('[REDACTED]');
    const next = transcriptMask(`key ${SECRET}`);
    expect(next).not.toContain(SECRET);
    expect(next).not.toBe('[REDACTED]');
  });
});

describe('transcriptMask when the rules cannot load', () => {
  it('returns a blanket marker, never the body', async () => {
    vi.resetModules();
    vi.doMock('@akasecurity/plugin-sdk', async (importActual) => ({
      ...(await importActual<typeof PluginSdk>()),
      bundledMaskingRules: () => null,
    }));
    const { transcriptMask: fresh } = await import('../src/transcript-mask.ts');
    expect(fresh(`key ${SECRET}`)).toBe('[REDACTED]');
    expect(fresh('plain text')).toBe('[REDACTED]');
    vi.doUnmock('@akasecurity/plugin-sdk');
  });
});
