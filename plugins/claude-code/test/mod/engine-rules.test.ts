// hooks/engine-rules.js, the rule data hooks/engine.js imports: it holds data and
// nothing else, and that data is the bundled packs as the real schema parses them.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { bundledDetections } from '@akasecurity/plugin-sdk';
import { POINTER_TOKEN_PATTERN, VAULT_INLINE_REVEAL_MAX_PER_MESSAGE } from '@akasecurity/schema';
import { describe, expect, it } from 'vitest';

const HOOKS_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'hooks');
const PREFIX = 'export const PARSED_DATA = ';

interface ParsedData {
  packs: { packId: string; rules: Record<string, unknown>[] }[];
  actions: Record<string, string>;
  pointerPattern: string;
  revealCap: number;
}

// Everything after the one export is parsed as JSON, so a function, an import or a
// second statement in the file throws here.
function readData(): ParsedData {
  const source = readFileSync(join(HOOKS_DIR, 'engine-rules.js'), 'utf8');
  if (!source.startsWith(PREFIX)) throw new Error('not a single export of PARSED_DATA');
  return JSON.parse(source.slice(PREFIX.length).replace(/;\n$/, '')) as ParsedData;
}

describe('hooks/engine-rules.js', () => {
  it('is one export of JSON data: no function, no import, no other statement', () => {
    expect(Object.keys(readData()).sort()).toEqual([
      'actions',
      'packs',
      'pointerPattern',
      'revealCap',
    ]);
  });

  it('holds every bundled pack and rule, without the documentation-only fields', () => {
    const want = bundledDetections().map(({ packId, rules }) => ({
      packId,
      rules: rules.map((rule) => {
        const shipped: Record<string, unknown> = { ...rule };
        delete shipped.examples;
        delete shipped.specVersion;
        return shipped;
      }),
    }));
    expect(readData().packs).toEqual(want);
  });

  it('holds an action for every rule, and the schema’s pointer pattern and reveal cap', () => {
    const data = readData();
    const ids = bundledDetections().flatMap(({ rules }) => rules.map(({ id }) => id));
    expect(Object.keys(data.actions).sort()).toEqual(ids.sort());
    expect(data.pointerPattern).toBe(POINTER_TOKEN_PATTERN.source);
    expect(data.revealCap).toBe(VAULT_INLINE_REVEAL_MAX_PER_MESSAGE);
  });
});
