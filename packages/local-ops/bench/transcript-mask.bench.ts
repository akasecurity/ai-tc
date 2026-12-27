/**
 * What `transcriptMask` costs on the bodies a transcript read masks: one page of
 * 200 bodies of 4 KB, and single 900 KB bodies of code, digits, hex, base64 and
 * one repeated letter.
 *
 *   pnpm --filter @akasecurity/local-ops bench -- bench/transcript-mask.bench.ts
 *
 * No assertions: a measurement, not a gate.
 */
import { bench, describe } from 'vitest';

import { transcriptMask } from '../src/transcript-mask.ts';

const BODY = 4096;
const PAGE = 200;
const LARGE = 900_000;

const fill = (unit: string, length: number): string =>
  unit.repeat(Math.ceil(length / unit.length)).slice(0, length);

const CODE = [
  'export function total(items: readonly Item[]): number {',
  '  let sum = 0;',
  '  for (const item of items) sum += item.price * item.count;',
  '  return Math.round(sum * 100) / 100;',
  '}',
  '',
].join('\n');

const PROSE =
  'The build failed on the second step because the cache key changed. ' +
  'Run the tests again with the lockfile restored and compare the output. ';

const BASE64 = Buffer.from(fill('transcript body bytes 0123456789 ', 3000)).toString('base64');

let hex = '';
for (let i = 0; hex.length < 4096; i += 1) hex += (i * 2654435761).toString(16);

const page = Array.from({ length: PAGE }, (_, i) =>
  fill(i % 2 === 0 ? CODE : PROSE, BODY - 8).concat(String(i).padStart(8, '0')),
);

const LARGE_BODIES: Record<string, string> = {
  code: fill(CODE, LARGE),
  digits: fill('0123456789', LARGE),
  hex: fill(hex, LARGE),
  base64: fill(BASE64, LARGE),
  'one letter': 'a'.repeat(LARGE),
};

// Every row is a masking pass, and a pass that has no rules answers a blanket
// marker at once. Prove the rules load and mask before believing any number.
{
  const token = ['ghp', '_', 'aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jK5'].join('');
  const out = transcriptMask(`deploy with ${token} today`);
  if (out === '[REDACTED]' || out.includes(token)) {
    throw new Error('transcriptMask did not mask a planted token with its rules');
  }
}

describe('transcriptMask', () => {
  bench(`a page of ${String(PAGE)} bodies of 4 KB`, () => {
    for (const body of page) transcriptMask(body);
  });

  for (const [name, body] of Object.entries(LARGE_BODIES)) {
    bench(`900 KB of ${name}`, () => {
      transcriptMask(body);
    });
  }
});
