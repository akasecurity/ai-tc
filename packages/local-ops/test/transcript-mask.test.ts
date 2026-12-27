import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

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
  return { ...actual, scanForMasking: vi.fn(actual.scanForMasking) };
});

const AT = String.fromCharCode(64);
const SECRET = ['ghp', '_', 'aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jK5'].join('');
const SECRET_B = ['ghp', '_', 'Zy9xW7vU5tS3rQ1pO9nM7lK5jI3hG1fE9dC7'].join('');
const EMAIL = ['jane.doe', AT, 'acme-corp.com'].join('');
const CARD = ['4111', '1111', '1111', '1111'].join('');
const MRN = ['MRN: ', 'A1B2C3', 'D4E5'].join('');
const POINTER = `[[aka:secret:ABCDEFG.${'A'.repeat(26)}.${'B'.repeat(16)}]]`;

function fixtureTexts(ruleId: string, withoutPinnedSpans = false): string[] {
  const dir = join(import.meta.dirname, '../../../rules', ruleId.split('/')[0] ?? '', 'fixtures');
  const file = `${ruleId.split('/')[1] ?? ''}.json`;
  if (!readdirSync(dir).includes(file)) return [];
  const rows = JSON.parse(readFileSync(join(dir, file), 'utf8')) as {
    text: string;
    shouldMatch: boolean;
    expectedSpans?: unknown;
  }[];
  return rows
    .filter((r) => r.shouldMatch && !(withoutPinnedSpans && r.expectedSpans !== undefined))
    .map((r) => r.text);
}

function implementationOf<T>(impl: T | undefined): T {
  if (impl === undefined) throw new Error('no implementation');
  return impl;
}

const realBundled = implementationOf(
  vi.mocked(PluginSdk.bundledMaskingRules).getMockImplementation(),
);
const realScanForMasking = implementationOf(
  vi.mocked(Detections.scanForMasking).getMockImplementation(),
);
const realScan = Detections.scan;

const scanned = (text: string, redactions: Detections.MatchResult[]): Detections.MaskingScan => ({
  redactions,
  findings: [],
  shieldedText: text,
});

beforeEach(() => {
  vi.mocked(PluginSdk.bundledMaskingRules).mockImplementation(realBundled);
  vi.mocked(Detections.scanForMasking).mockImplementation(realScanForMasking);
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
    vi.mocked(Detections.scanForMasking).mockImplementation(() =>
      scanned(text, [hit(7, 14, 'ABCDEFG'), hit(11, 17, 'EFGHIJ', 'pii')]),
    );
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

  it('hands the scan the original text, pointers unshielded', () => {
    const text = `use ${POINTER} now`;
    transcriptMask(text);
    expect(vi.mocked(Detections.scanForMasking).mock.calls.at(-1)?.[0]).toBe(text);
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
    const passed = vi.mocked(Detections.scanForMasking).mock.calls.at(-1)?.[1] ?? [];
    expect(passed.length).toBeGreaterThan(0);
    for (const rule of passed) expect(TRANSCRIPT_MASKED_CATEGORIES).toContain(rule.category);
  });

  it('drops a finding in another category even if the scan returns one', () => {
    vi.mocked(Detections.scanForMasking).mockImplementation((text) =>
      scanned(text, [
        {
          ruleId: 'x',
          category: 'code_context',
          severity: 'low',
          span: { start: 0, end: 4 },
          rawMatch: 'edit',
          confidence: 1,
        },
      ]),
    );
    expect(transcriptMask('edit file')).toBe('edit file');
  });

  it('returns a blanket marker when a scan throws, and recovers on the next call', () => {
    vi.mocked(Detections.scanForMasking).mockImplementationOnce(() => {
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

  it('returns the blanket marker when the scan reports lost coverage', () => {
    vi.mocked(Detections.scanForMasking).mockImplementation(() => null);
    expect(transcriptMask(`a ${SECRET}`)).toBe('[REDACTED]');
  });

  it('returns the blanket marker for a key about as long as the regex input limit', () => {
    const DASHES = '-'.repeat(5);
    const begin = `${DASHES}BEGIN RSA PRIVATE ${['K', 'EY'].join('')}${DASHES}`;
    const body = Array.from(
      { length: 3_400 },
      (_, i) => `${String(i).padStart(6, '0')}${'Qk9Lm2Np4R'.repeat(5)}`,
    );
    const block = [begin, ...body].join('\n');
    expect(block.length).toBeGreaterThan(Detections.MAX_REGEX_INPUT_LENGTH - 10_000);
    expect(block.length).toBeLessThan(Detections.MAX_REGEX_INPUT_LENGTH);
    expect(transcriptMask(`${block}\n\n${filler(300_000)}`)).toBe('[REDACTED]');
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
});

describe('transcriptMask categories', () => {
  it('lists exactly the four categories', () => {
    expect([...TRANSCRIPT_MASKED_CATEGORIES].sort()).toEqual(['financial', 'phi', 'pii', 'secret']);
  });

  it('has every masked category checked against the match ceiling', () => {
    for (const category of TRANSCRIPT_MASKED_CATEGORIES) {
      expect(Detections.CEILING_CHECKED_CATEGORIES).toContain(category);
    }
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

describe('transcriptMask against a rule that stops at its match ceiling', () => {
  const NEAR_MISS = ['4111', '1111', '1111', '1112'].join('');
  const DOB = '07/21/1962';
  const dobRun = (n: number): string => Array.from({ length: n }, () => '03/14/1985').join(' ');
  const cardRun = (n: number): string => Array.from({ length: n }, () => NEAR_MISS).join(' ');

  it.each([
    ['last', (noise: string, value: string) => `${noise} ${value}`],
    ['first', (noise: string, value: string) => `${value} ${noise}`],
    [
      'in the middle',
      (noise: string, value: string) => `${noise.slice(0, 80_000)} ${value} ${noise.slice(80_000)}`,
    ],
  ])('masks a valid card among 10,000 failing the checksum, %s', (_where, place) => {
    const out = transcriptMask(place(cardRun(10_000), CARD));
    expect(out).not.toBe('[REDACTED]');
    expect(out).not.toContain(CARD);
  });

  // These run many times slower with coverage on, which CI has. The corpus cannot
  // be smaller, since 10,000 is the match ceiling, so they have their own limit.
  it.each([
    ['last', (noise: string, value: string) => `${noise} ${value}`],
    ['first', (noise: string, value: string) => `${value} ${noise}`],
    [
      'in the middle',
      (noise: string, value: string) => `${noise.slice(0, 55_000)} ${value} ${noise.slice(55_000)}`,
    ],
  ])(
    'masks a labelled birth date among 10,000 ungated dates, %s',
    (_where, place) => {
      const out = transcriptMask(place(dobRun(10_000), `date of birth ${DOB}`));
      expect(out).not.toBe('[REDACTED]');
      expect(out).not.toContain(DOB);
    },
    120_000,
  );

  it('masks a value after 10,000 short keyword hits', () => {
    const out = transcriptMask(`${'"full_name": "'.repeat(10_000)} ${CARD}`);
    expect(out).not.toBe('[REDACTED]');
    expect(out).not.toContain(CARD);
  });

  it('has no masking rule whose shortest known match is under 5 characters', () => {
    const rules =
      realBundled()?.filter((r) => TRANSCRIPT_MASKED_CATEGORIES.includes(r.category)) ?? [];
    expect(rules.length).toBeGreaterThan(0);
    const shortest: [string, number][] = [];
    for (const rule of rules) {
      const m = rule.matcher;
      if (m.type === 'keyword') {
        shortest.push([rule.id, Math.min(...m.keywords.map((k) => k.length))]);
      } else {
        const re = new RegExp(m.pattern, m.flags.includes('g') ? m.flags : `${m.flags}g`);
        const samples = [...(rule.examples ?? []), ...fixtureTexts(rule.id)];
        for (const sample of samples) {
          for (const hit of sample.matchAll(re)) {
            if (hit[0].length > 0) shortest.push([rule.id, hit[0].length]);
          }
        }
      }
    }
    const tooShort = shortest.filter(([, n]) => n < 5);
    expect(tooShort).toEqual([]);
  });
});

describe('transcriptMask over a long hex run', () => {
  const toHex = (value: string): string => Buffer.from(value).toString('hex');
  const tokens = [
    'aB3dE5gH7jK9',
    'Zy9xW7vU5tS3',
    'Qw2eR4tY6uI8',
    'Mn1bV3cX5zL7',
    'Pl0oK9iJ8uH7',
  ].map((tail) => ['ghp', '_', tail, 'mN1pQ3sT5vW7yZ9bD1fH3jK5'].join(''));
  const hexBody = (): { hex: string; needles: string[] } => {
    const parts: string[] = [];
    for (let i = 0; i < 5; i++) {
      parts.push(filler(5_000 + i * 1_001), ` key ${tokens[i] ?? SECRET} `);
    }
    parts.push(filler(70_847 - parts.join('').length));
    const hex = toHex(parts.join(''));
    return { hex, needles: tokens.map((t) => toHex(t.slice(4, 30))) };
  };

  it.each([100_000, 100_001])('masks tokens in a 141,694-digit run starting at %i', (start) => {
    const { hex, needles } = hexBody();
    expect(hex.length).toBe(141_694);
    const out = transcriptMask(`${filler(start - 1)} ${hex}\n${filler(1_000)}`);
    for (const needle of needles) expect(out.toLowerCase()).not.toContain(needle.toLowerCase());
  });

  it.each([0, 1, 2, 3, 4, 5, 6, 7])('masks tokens in wrapped hex at start offset +%i', (shift) => {
    const { hex, needles } = hexBody();
    const wrapped = hex.match(/.{1,60}/g)?.join('\n') ?? '';
    const out = transcriptMask(`${filler(99_999 + shift)}\n${wrapped}\n${filler(1_000)}`);
    const flat = out.replace(/\s/g, '').toLowerCase();
    for (const needle of needles) expect(flat).not.toContain(needle.toLowerCase());
  });
});

function pseudoRandom(n: number, seed = 12345): string {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  let out = '';
  let x = seed;
  while (out.length < n) {
    x = (x * 1103515245 + 12345) & 0x7fffffff;
    out += alphabet[x % alphabet.length] ?? 'a';
  }
  return out;
}

function xxdDump(text: string): string {
  const bytes = Buffer.from(text);
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.subarray(i, i + 16);
    const pairs: string[] = [];
    for (let k = 0; k < chunk.length; k += 2) pairs.push(chunk.subarray(k, k + 2).toString('hex'));
    const ascii = [...chunk]
      .map((v) => (v >= 32 && v < 127 ? String.fromCharCode(v) : '.'))
      .join('');
    lines.push(`${i.toString(16).padStart(8, '0')}: ${pairs.join(' ').padEnd(39)}  ${ascii}`);
  }
  return lines.join('\n');
}

describe('transcriptMask on a long value that needs its head', () => {
  it('masks an assignment of 25,000 characters starting at offset 19,000', () => {
    const value = pseudoRandom(25_190);
    const out = transcriptMask(`${filler(19_000)}\nMY_API_KEY=${value}\n${filler(20_000)}`);
    for (const at of [0, 5_000, 12_000, 20_000, 25_000]) {
      expect(out).not.toContain(value.slice(at, at + 60));
    }
  });

  it('masks an xxd dump of a 6,700-character private key', () => {
    const key = [
      '-----BEGIN RSA PRIVATE KEY-----',
      ...Array.from({ length: 100 }, (_, i) => pseudoRandom(64, i + 1) + String(i)),
      '-----END RSA PRIVATE KEY-----',
    ].join('\n');
    const dump = xxdDump(key);
    const out = transcriptMask(`${filler(19_000)}\n${dump}\n${filler(20_000)}`);
    const raw = dump.split('\n').filter((line) => out.includes(line));
    expect(raw).toEqual([]);
  });

  it('masks wrapped hex whose first line has an odd digit count', () => {
    const value = pseudoRandom(30_000, 7);
    const hex = Buffer.from(`${filler(3_000)} MY_API_KEY=${value} ${filler(500)}`).toString('hex');
    const wrapped = [hex.slice(0, 59), ...(hex.slice(59).match(/.{1,60}/g) ?? [])].join('\n');
    const out = transcriptMask(`${filler(45_000)}\n${wrapped}\n${filler(5)}`);
    const flat = out.replace(/\s/g, '').toLowerCase();
    const valueHex = Buffer.from(value).toString('hex');
    for (const at of [0, 5_000, 10_000, 20_000, 28_000]) {
      expect(flat).not.toContain(valueHex.slice(at * 2, at * 2 + 60));
    }
  });
});

describe('transcriptMask against each scan pass on its own', () => {
  const reference = (text: string, chunk: number, step: number): string[] => {
    const rules =
      realBundled()?.filter((r) => TRANSCRIPT_MASKED_CATEGORIES.includes(r.category)) ?? [];
    const seen: string[] = [];
    for (let start = 0; start < text.length; start += step) {
      for (const m of realScan(text.slice(start, start + chunk), rules)) {
        if (m.rawMatch.length >= 8) seen.push(m.rawMatch);
      }
      if (start + chunk >= text.length) break;
    }
    return seen;
  };

  it('masks everything either pass masks across 100 fixture bodies', { timeout: 300_000 }, () => {
    const texts = (realBundled() ?? [])
      .filter((r) => TRANSCRIPT_MASKED_CATEGORIES.includes(r.category))
      .flatMap((r) => fixtureTexts(r.id, true))
      .filter((t) => t.length >= 8 && !t.includes('[[aka:'));
    expect(texts.length).toBeGreaterThan(20);
    const missed: string[] = [];
    for (let body = 0; body < 100; body++) {
      const pick = (i: number): string => texts[(body * 7 + i * 13) % texts.length] ?? '';
      let text = '';
      for (let i = 0; text.length < 120_000; i++) {
        text += `${filler(2_500 + ((body * 311 + i * 97) % 1_500))}\n${pick(i)}\n`;
      }
      text = text.slice(0, 120_000);
      const out = transcriptMask(text);
      const small = reference(
        text,
        Detections.MASKING_CHUNK_LENGTH,
        Detections.MASKING_CHUNK_LENGTH - Detections.MASKING_CHUNK_OVERLAP,
      );
      const whole = reference(
        text,
        Detections.MAX_REGEX_INPUT_LENGTH,
        Detections.MAX_REGEX_INPUT_LENGTH,
      );
      for (const hit of [...small, ...whole]) {
        if (out.includes(hit)) missed.push(`${String(body)}: ${hit.slice(0, 20)}`);
      }
    }
    expect(missed).toEqual([]);
  });
});
