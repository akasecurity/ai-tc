import { describe, expect, it } from 'vitest';

import { toolUseIdOf } from '../src/tool-use-id.ts';

describe('toolUseIdOf', () => {
  it('keeps a usable id', () => {
    expect(toolUseIdOf('toolu_1')).toBe('toolu_1');
    expect(toolUseIdOf('x'.repeat(200))).toBe('x'.repeat(200));
  });

  it.each([undefined, null, 7, {}, [], '', '   ', 'x'.repeat(201)])('drops %j', (value) => {
    expect(toolUseIdOf(value)).toBeUndefined();
  });
});
