import { describe, expect, it } from 'vitest';

import { viewOf } from '../../../src/activity/transcript/step-view.ts';
import { step } from './fixtures.ts';

describe('the verb a call is told with', () => {
  it.each([
    ['tool', 'Read', 'Explored'],
    ['tool', 'grep', 'Explored'],
    ['tool', 'list_dir', 'Explored'],
    ['tool', 'Bash', 'Ran'],
    ['tool', null, 'Ran'],
    ['edit', 'apply_patch', 'Edited'],
    ['edit', 'Read', 'Edited'],
    ['commit', null, null],
    ['user', null, null],
  ] as const)('tells a %s step of %s as %s', (kind, tool, verb) => {
    expect(viewOf(step({ kind, tool })).verb).toBe(verb);
  });

  it('does not read a shell command for what it does', () => {
    expect(viewOf(step({ kind: 'tool', tool: 'Bash' })).verb).toBe('Ran');
  });
});
