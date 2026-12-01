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
const CARD = ['4111', '1111', '1111', '1111'].join('');
const MRN = ['MRN: ', 'A1B2C3', 'D4E5'].join('');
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

const FILLER = 'lorem ipsum dolor sit amet. ';
const filler = (n: number): string => FILLER.repeat(Math.ceil(n / FILLER.length)).slice(0, n);
const window = Detections.MAX_REGEX_INPUT_LENGTH;
const b64 = (v: string): string => Buffer.from(v).toString('base64');

function longestSharedRun(out: string, secret: string): number {
  let best = 0;
  for (let i = 0; i < secret.length; i++) {
    let n = best + 1;
    while (i + n <= secret.length && out.includes(secret.slice(i, i + n))) n++;
    best = Math.max(best, n - 1);
  }
  return best;
}

describe('transcriptMask past the engine window', () => {
  it('masks a token at the end of a 216,000-character body', () => {
    const out = transcriptMask(`${filler(216_000)} ${SECRET}`);
    expect(out).not.toContain(SECRET.slice(4));
  });

  it('masks the base64 form of a token past the window', () => {
    const encoded = b64(`token=${SECRET}`);
    const out = transcriptMask(`${filler(216_000)} ${encoded}`);
    expect(out).not.toContain(encoded);
  });

  it('masks a token straddling character 200,000', () => {
    const at = window - 20;
    const out = transcriptMask(`${filler(at)} ${SECRET} ${filler(30_000)}`);
    expect(out).not.toContain(SECRET.slice(4));
  });

  it('masks a token placed across every chunk edge', () => {
    const total = 520_000;
    for (const edge of [160_000, 180_000, 200_000, 320_000, 340_000, 500_000]) {
      for (const shift of [-40, -20, -1, 0]) {
        const at = edge + shift;
        const body = `${filler(at)} ${SECRET} ${filler(total - at)}`;
        expect(transcriptMask(body), `edge ${String(edge)} shift ${String(shift)}`).not.toContain(
          SECRET.slice(4),
        );
      }
    }
  });

  it('masks a PEM block across an edge', () => {
    const pem = [
      '-----BEGIN RSA PRIVATE KEY-----',
      ...Array.from(
        { length: 25 },
        (_, i) =>
          `MIIEowIBAAKCAQEA${String(i).padStart(2, '0')}x7Qk9Lm2Np4Rs6Tu8Vw0Yz1Bc3De5Fg7Hi9Jk1Lm3Np5Rs7`,
      ),
      '-----END RSA PRIVATE KEY-----',
    ].join('\n');
    for (const at of [window - 1_000, 160_000 - 1_000, 320_000 - 1_000]) {
      const out = transcriptMask(`${filler(at)}\n${pem}\n${filler(60_000)}`);
      expect(out).not.toContain('MIIEowIBAAKCAQEA10x7Qk9');
      expect(out).not.toContain('MIIEowIBAAKCAQEA20x7Qk9');
    }
  });

  it('does not split a surrogate pair at a chunk edge', () => {
    const emoji = '\u{1F600}';
    const body = emoji.repeat(250_000) + ` ${SECRET}`;
    const out = transcriptMask(body);
    expect(out).not.toContain(SECRET.slice(4));
    expect(out).not.toContain('\ufffd');
  });

  it('returns the blanket marker when a rule reaches its match ceiling', () => {
    const detections = vi.mocked(Detections.scan);
    detections.mockImplementation(
      () =>
        Array.from({ length: Detections.MAX_MATCHES_PER_RULE }, (_, i) => ({
          ruleId: 'r',
          category: 'secret',
          severity: 'high',
          span: { start: i, end: i + 1 },
          rawMatch: 'x',
          confidence: 1,
        })) as unknown as Detections.MatchResult[],
    );
    expect(transcriptMask(`a ${SECRET}`)).toBe('[REDACTED]');
  });

  it('finishes a 900 KB body and still masks inside it', () => {
    const body = `${SECRET} ${filler(450_000)} ${EMAIL} ${filler(450_000)} ${SECRET_B}`;
    const out = transcriptMask(body);
    expect(out).not.toContain(SECRET.slice(4));
    expect(out).not.toContain(EMAIL);
    expect(out).not.toContain(SECRET_B.slice(4));
  });
});

describe('transcriptMask beside a pointer', () => {
  const PEM_LINES = Array.from(
    { length: 6 },
    (_, i) => `MIIEowIBAAKCAQEA${String(i)}x7Qk9Lm2Np4Rs6Tu8Vw0Yz1Bc3De5Fg7Hi9Jk1Lm3`,
  );

  it('masks a PEM key with a pointer on an inner line', () => {
    const lines = [...PEM_LINES];
    lines[3] = POINTER;
    const text = [
      '-----BEGIN RSA PRIVATE KEY-----',
      ...lines,
      '-----END RSA PRIVATE KEY-----',
    ].join('\n');
    const out = transcriptMask(text);
    expect(out).toContain(POINTER);
    for (const line of PEM_LINES.filter((_, i) => i !== 3)) {
      expect(longestSharedRun(out, line)).toBeLessThanOrEqual(3);
    }
  });

  it('masks a quoted password followed by a pointer', () => {
    const password = ['Tr0ub4dor', '&3xKq9ZvLm'].join('');
    const out = transcriptMask(`password = "${password}"${POINTER}`);
    expect(out).toContain(POINTER);
    expect(longestSharedRun(out, password)).toBeLessThanOrEqual(3);
  });

  it('masks a connection string whose password ends in a pointer', () => {
    const password = ['Tr0ub4dor', '3xKq9ZvLm'].join('');
    const out = transcriptMask(`postgres://admin:${password}${POINTER}@db.internal:5432/app`);
    expect(out).toContain(POINTER);
    expect(longestSharedRun(out, password)).toBeLessThanOrEqual(3);
  });

  it('still drops a finding wholly inside a pointer', () => {
    const text = `x ${POINTER} y`;
    const start = text.indexOf(POINTER);
    vi.mocked(Detections.scan).mockImplementation(
      () =>
        [
          {
            ruleId: 'r',
            category: 'secret',
            severity: 'high',
            span: { start: start + 2, end: start + 12 },
            rawMatch: 'x',
            confidence: 1,
          },
        ] as unknown as Detections.MatchResult[],
    );
    expect(transcriptMask(text)).toBe(text);
  });
});

describe('transcriptMask categories', () => {
  it('lists exactly the four categories', () => {
    expect([...TRANSCRIPT_MASKED_CATEGORIES].sort()).toEqual(['financial', 'phi', 'pii', 'secret']);
  });

  it('masks a real phi value and a real financial value', () => {
    const out = transcriptMask(`${MRN} paid with ${CARD}`);
    expect(out).not.toContain('A1B2C3D4E5');
    expect(out).not.toContain(CARD);
    expect(out).toContain('[REDACTED:PHI]');
    expect(out).toContain('[REDACTED:FINANCIAL]');
  });
});

describe('transcriptMask when no masking rule is loaded', () => {
  it('returns a blanket marker when only other categories are present', async () => {
    vi.resetModules();
    vi.doMock('@akasecurity/plugin-sdk', async (importActual) => {
      const actual = await importActual<typeof PluginSdk>();
      return {
        ...actual,
        bundledMaskingRules: () =>
          (actual.bundledMaskingRules() ?? []).filter((r) => r.category === 'code_context'),
      };
    });
    const { transcriptMask: fresh } = await import('../src/transcript-mask.ts');
    expect(fresh(`key ${SECRET}`)).toBe('[REDACTED]');
    vi.doUnmock('@akasecurity/plugin-sdk');
  });
});
