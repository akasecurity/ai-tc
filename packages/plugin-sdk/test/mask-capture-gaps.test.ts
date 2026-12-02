import { MAX_REGEX_INPUT_LENGTH } from '@akasecurity/detections';
import { describe, expect, it } from 'vitest';

import { maskText, scanText } from '../src/mask.ts';

// Values are assembled from fragments so this file holds no literal secret.
const SECRET = ['ghp', '_', 'aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jK5'].join('');
const SECRET_B = ['ghp', '_', 'Zy9xW7vU5tS3rQ1pO9nM7lK5jI3hG1fE9dC7'].join('');
const CARD = ['4111', '1111', '1111', '1111'].join('');
const NEAR_MISS_CARD = ['4111', '1111', '1111', '1112'].join('');
const POINTER = `[[aka:secret:ABCDEFG.${'A'.repeat(26)}.${'B'.repeat(16)}]]`;
const DASHES = '-'.repeat(5);
const KEY_WORD = ['K', 'EY'].join('');
const PEM_BEGIN = `${DASHES}BEGIN RSA PRIVATE ${KEY_WORD}${DASHES}`;
const PEM_END = `${DASHES}END RSA PRIVATE ${KEY_WORD}${DASHES}`;

const FILLER = 'lorem ipsum dolor sit amet. ';
const filler = (n: number): string => FILLER.repeat(Math.ceil(n / FILLER.length)).slice(0, n);
const toHex = (value: string): string => Buffer.from(value).toString('hex');

function longestSharedRun(out: string, secret: string): number {
  let best = 0;
  for (let i = 0; i < secret.length; i++) {
    let n = best + 1;
    while (i + n <= secret.length && out.includes(secret.slice(i, i + n))) n++;
    best = Math.max(best, n - 1);
  }
  return best;
}

describe('scanText beside a vault pointer', () => {
  it('masks a quoted password followed by a pointer and keeps the pointer', () => {
    const password = ['Tr0ub4dor', '&3xKq9ZvLm'].join('');
    const { masked } = scanText(`password = "${password}"${POINTER}`);
    expect(masked).toContain(POINTER);
    expect(longestSharedRun(masked, password)).toBeLessThanOrEqual(3);
  });

  it('masks a connection-string password that ends in a pointer', () => {
    const password = ['Tr0ub4dor', '3xKq9ZvLm'].join('');
    const { masked } = scanText(`postgres://admin:${password}${POINTER}@db.internal:5432/app`);
    expect(masked).toContain(POINTER);
    expect(longestSharedRun(masked, password)).toBeLessThanOrEqual(3);
  });

  it('masks a connection-string password whose user is a pointer', () => {
    const password = ['Tr0ub4dor', '3xKq9ZvLm'].join('');
    const { masked } = scanText(`postgres://${POINTER}:${password}@db.internal:5432/app`);
    expect(masked).toContain(POINTER);
    expect(longestSharedRun(masked, password)).toBeLessThanOrEqual(3);
  });

  it('masks a PEM body with a pointer on an inner line', () => {
    const lines = Array.from(
      { length: 6 },
      (_, i) => `MIIEowIBAAKCAQEA${String(i)}x7Qk9Lm2Np4Rs6Tu8Vw0Yz1Bc3De5Fg7Hi9Jk1Lm3`,
    );
    const withPointer = [...lines];
    withPointer[3] = POINTER;
    const { masked } = scanText([PEM_BEGIN, ...withPointer, PEM_END].join('\n'));
    expect(masked).toContain(POINTER);
    for (const line of lines.filter((_, i) => i !== 3)) {
      expect(longestSharedRun(masked, line)).toBeLessThanOrEqual(3);
    }
  });

  it('reports no finding for a pointer alone, a labelled pointer, or a pointer beside a value', () => {
    expect(scanText(`use ${POINTER} now`)).toEqual({ masked: `use ${POINTER} now`, findings: [] });
    expect(scanText(`password = "${POINTER}"`).findings).toEqual([]);
    const { findings } = scanText(`${POINTER} ${SECRET}`);
    expect(findings.length).toBeGreaterThan(0);
    for (const f of findings) expect(f.maskedMatch).not.toContain('aka:');
  });
});

describe('scanText past the engine window', () => {
  it('masks a token at the end of a 216,000-character capture', () => {
    const { masked, findings } = scanText(`${filler(216_000)} ${SECRET}`);
    expect(masked).not.toContain(SECRET.slice(4));
    expect(findings.filter((f) => f.ruleId === 'secrets/github-pat')).toHaveLength(1);
  });

  it('masks the base64 form of a token past the window', () => {
    const encoded = Buffer.from(`token=${SECRET}`).toString('base64');
    expect(maskText(`${filler(216_000)} ${encoded}`)).not.toContain(encoded);
  });

  it('masks a token straddling character 200,000', () => {
    const at = MAX_REGEX_INPUT_LENGTH - 20;
    expect(maskText(`${filler(at)} ${SECRET} ${filler(30_000)}`)).not.toContain(SECRET.slice(4));
  });

  it('masks a token at every chunk edge and reports it once', () => {
    for (const at of [39_990, 40_000, 60_000, 180_000, 199_990, 340_000]) {
      const { masked, findings } = scanText(`${filler(at)} ${SECRET} ${filler(380_000 - at)}`);
      expect(masked, String(at)).not.toContain(SECRET.slice(4));
      expect(
        findings.filter((f) => f.ruleId === 'secrets/github-pat'),
        String(at),
      ).toHaveLength(1);
    }
  });

  it('masks every value in a 900 KB capture', () => {
    const body = `${SECRET} ${filler(450_000)} ${CARD} ${filler(450_000)} ${SECRET_B}`;
    const masked = maskText(body);
    expect(masked).not.toContain(SECRET.slice(4));
    expect(masked).not.toContain(CARD);
    expect(masked).not.toContain(SECRET_B.slice(4));
  });

  it('does not split a surrogate pair at a chunk edge', () => {
    const masked = maskText('\u{1F600}'.repeat(150_000) + ` ${SECRET}`);
    expect(masked).not.toContain(SECRET.slice(4));
    expect(masked).not.toContain('�');
  });
});

describe('scanText after 10,000 look-alikes', () => {
  const noise = Array.from({ length: 10_000 }, () => NEAR_MISS_CARD).join(' ');

  it.each([
    ['last', `${noise} ${CARD}`],
    ['first', `${CARD} ${noise}`],
    ['in the middle', `${noise.slice(0, 80_000)} ${CARD} ${noise.slice(80_000)}`],
  ])('masks a valid card among 10,000 failing the checksum, %s', (_where, body) => {
    expect(maskText(body)).not.toContain(CARD);
  });
});

describe('scanText on a hex run', () => {
  it('masks a hex-encoded token that starts at an odd nibble', () => {
    const hex = toHex(`key ${SECRET} end of value`);
    const masked = maskText(`f${hex}`);
    expect(masked.toLowerCase()).not.toContain(toHex(SECRET.slice(4, 30)));
  });

  it.each([0, 1])('masks a hex run that a chunk edge splits at offset +%i', (shift) => {
    const hex = toHex(`${filler(30_000)} key ${SECRET} ${filler(30_000)}`);
    const masked = maskText(`${filler(9_999 + shift)} ${hex}\n${filler(1_000)}`);
    expect(masked.toLowerCase()).not.toContain(toHex(SECRET.slice(4, 30)));
  });
});

function pseudoBase64(n: number, seed: number): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let out = '';
  let x = seed;
  while (out.length < n) {
    x = (x * 1103515245 + 12345) & 0x7fffffff;
    out += alphabet[x % alphabet.length] ?? 'A';
  }
  return out;
}

const bodyLines = (count: number): string[] =>
  Array.from({ length: count }, (_, i) => pseudoBase64(64, i + 1));

describe('scanText on a private key block', () => {
  it.each([100, 300, 1_000])('masks every body line of a %i-line PEM key', (count) => {
    const lines = bodyLines(count);
    const masked = maskText([PEM_BEGIN, ...lines, PEM_END].join('\n'));
    const raw = lines.filter((line) => masked.includes(line));
    expect(raw).toEqual([]);
  });

  it.each([300, 1_000])('masks every body line of a %i-line PEM key with no END line', (count) => {
    const lines = bodyLines(count);
    const masked = maskText([PEM_BEGIN, ...lines, '', 'next paragraph of the note'].join('\n'));
    expect(lines.filter((line) => masked.includes(line))).toEqual([]);
    expect(masked).toContain('next paragraph of the note');
  });

  const PGP_BEGIN = `${DASHES}BEGIN PGP PRIVATE ${KEY_WORD} BLOCK${DASHES}`;
  const PGP_END = `${DASHES}END PGP PRIVATE ${KEY_WORD} BLOCK${DASHES}`;

  it.each([4, 300])('masks the body of a %i-line PGP private key block', (count) => {
    const lines = bodyLines(count);
    const checksum = `=${pseudoBase64(4, 99)}`;
    const block = [
      PGP_BEGIN,
      'Version: GnuPG v2',
      'Comment: test key',
      '',
      ...lines,
      checksum,
      PGP_END,
    ];
    const masked = maskText(`${block.join('\n')}\nafter the block`);
    expect(lines.filter((line) => masked.includes(line))).toEqual([]);
    expect(masked).not.toContain(checksum);
    expect(masked).toContain('after the block');
  });

  it('masks the body of a PGP block written with escaped newlines', () => {
    const lines = bodyLines(5);
    const block = [PGP_BEGIN, '', ...lines, PGP_END].join('\\n');
    const masked = maskText(`key: "${block}"`);
    expect(lines.filter((line) => masked.includes(line))).toEqual([]);
  });
});

describe('scanText reports only whole values', () => {
  it.each([
    ['a pointer user in a connection string', `postgres://${POINTER}:pw9x@db.internal:5432/app`],
    [
      'a pointer password in a connection string',
      `postgres://admin:pw9x${POINTER}@db.internal:5432`,
    ],
    ['a quoted pointer', `"auth": "${POINTER}"`],
    ['a pointer after a basic auth header', `Authorization: Basic ${POINTER}`],
  ])('reports no piece of a match split by %s', (_label, text) => {
    const { masked, findings } = scanText(text);
    expect(masked).toContain(POINTER);
    for (const f of findings) {
      const hit = text.slice(f.span.start, f.span.end);
      expect(hit).not.toMatch(
        /^(postgres:\/\/|"auth": "|"|Authorization: Basic\s*|@db\.internal:5432)$/,
      );
    }
  });
});

describe('scanText with a scan limit', () => {
  it('masks and reports within the limit and returns only that prefix', () => {
    const text = `key ${SECRET} ${filler(100_000)} ${SECRET_B}`;
    const { masked, findings } = scanText(text, undefined, { scanLimit: 50_000 });
    expect(masked).toHaveLength(50_000 - SECRET.length + '[REDACTED:SECRET]'.length);
    expect(masked).not.toContain(SECRET.slice(4));
    expect(findings.map((f) => f.ruleId)).toEqual(['secrets/github-pat']);
  });

  it('does not report a value cut by the limit', () => {
    const text = `${filler(1_000)} ${SECRET}`;
    const { findings } = scanText(text, undefined, { scanLimit: 1_010 });
    expect(findings).toEqual([]);
  });
});
