import { describe, expect, it } from 'vitest';

import { exceptionAppliesWhere, isKeywordRule } from '../src/zod/exception.ts';

describe('exceptionAppliesWhere', () => {
  it('reads anywhere with no conditions, or an empty bag', () => {
    expect(exceptionAppliesWhere(null)).toBe('anywhere');
    expect(exceptionAppliesWhere({})).toBe('anywhere');
  });

  it('names every narrowing a grant carries', () => {
    expect(exceptionAppliesWhere({ repo: 'payments-api' })).toBe('only in repo payments-api');
    expect(
      exceptionAppliesWhere({ repo: 'payments-api', sourceTool: 'claude-code', provider: 'x' }),
    ).toBe('only in repo payments-api, tool claude-code, provider x');
  });
});

describe('isKeywordRule', () => {
  it('is true for a keyword matcher and false for a regex one', () => {
    expect(
      isKeywordRule({ matcher: { type: 'keyword', keywords: ['label:'], caseSensitive: false } }),
    ).toBe(true);
    expect(isKeywordRule({ matcher: { type: 'regex', pattern: 'x', flags: '' } })).toBe(false);
  });
});
