// build/engine.mjs, driven in-process: the shipped build, and the checks that
// fail it rather than ship a module the mod runtime cannot load.
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
// @ts-expect-error build/engine.mjs is plain JavaScript
import { buildEngine } from '../../build/engine.mjs';

interface Built {
  file: string;
  bytes: number;
  rulesBytes: number;
  source: string;
}
const build = buildEngine as (options?: { stdin?: string; outFile?: string }) => Promise<Built>;

const out = mkdtempSync(join(tmpdir(), 'aka-build-engine-'));
afterAll(() => {
  removeTree(out);
});

describe('buildEngine', () => {
  it('writes the engine and, beside it, the rule data it imports', async () => {
    const built = await build({ outFile: join(out, 'engine.js') });
    expect(built.source.includes('registerBundledPacks')).toBe(true);
    expect([...built.source.matchAll(/\bfrom\s*"([^"]+)"/g)].map((m) => m[1])).toEqual([
      './engine-rules.js',
    ]);
    const rules = readFileSync(join(out, 'engine-rules.js'), 'utf8');
    expect(rules.includes('"secrets/twilio-key"')).toBe(true);
    expect(built.rulesBytes).toBe(Buffer.byteLength(rules));
  });

  it.each([
    [
      'a node: import',
      `import { sep } from 'node:path'; export const x = sep;`,
      'Could not resolve',
    ],
    ['a require shim', `export const x = typeof require;`, 'require shim'],
    [
      'a dynamic import of the rule data',
      `export const x = () => import('aka:parsed-packs');`,
      'unbundled imports: dynamic-import',
    ],
    [
      'a static import other than the rule data',
      `import { x } from 'https://example.com/other.js'; export const y = x;`,
      'unbundled imports: import-statement https://example.com/other.js',
    ],
    ['import.meta', `export const x = import.meta.url;`, 'import.meta'],
  ])('fails the build on %s', async (_name, stdin, problem) => {
    await expect(build({ stdin, outFile: join(out, 'bad.js') })).rejects.toThrow(problem);
  });
});
