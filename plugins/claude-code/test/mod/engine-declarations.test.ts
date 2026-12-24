// hooks/engine.d.ts is written by hand: the types behind the engine come from
// packages the published plugin does not carry, so a bundled declaration file
// could not name them. This holds it to the source hooks/engine.js is built
// from: `pnpm typecheck` fails here when a declared signature, or a type it
// names, is not the same as in that source.
import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import type * as declared from '../../hooks/engine.js';
import * as built from '../../src/mod/engine-entry.ts';

// The declarations keep the policy opaque, so it is read here as the built one.
type AsBuilt<T> = T extends declared.ModPolicy ? built.ModPolicy : T;
type WithBuiltPolicy<F> = F extends (...args: infer A) => infer R
  ? (...args: { [K in keyof A]: AsBuilt<A[K]> }) => AsBuilt<R>
  : F;

// Identity, not assignability: assignability lets a parameter, an optional field
// or a union member be on one side only.
type Same<X, Y> =
  (<T>(t: T) => T extends X ? 1 : 2) extends <T>(t: T) => T extends Y ? 1 : 2 ? true : false;

// The declared names that are missing from the source or differ from it.
type Drifted = {
  [K in keyof typeof declared]: K extends keyof typeof built
    ? Same<WithBuiltPolicy<(typeof declared)[K]>, (typeof built)[K]> extends true
      ? never
      : K
    : K;
}[keyof typeof declared];
// A type error here names the functions that drifted.
const drifted: [Drifted] extends [never] ? null : Drifted = null;

describe('hooks/engine.d.ts', () => {
  it('declares only functions the engine entry exports', () => {
    const source = readFileSync(new URL('../../hooks/engine.d.ts', import.meta.url), 'utf8');
    const names = [...source.matchAll(/^export declare function (\w+)/gm)].map((m) => m[1] ?? '');
    expect(names).toContain('planPromptWith');
    expect(drifted).toBeNull();
    const exported = built as Record<string, unknown>;
    expect(names.filter((name) => typeof exported[name] !== 'function')).toEqual([]);
  });
});
