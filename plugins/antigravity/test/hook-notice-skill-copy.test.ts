import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { hookNotice } from '../src/hook-notice.ts';

// The scripts can only tell whether the hook ran if the skill hands them the
// conversation id, so the command line in each file is half of the feature.
const read = (file: string): string =>
  readFileSync(fileURLToPath(new URL(`../skills/${file}`, import.meta.url)), 'utf8');
const flat = (file: string): string => read(file).replace(/\s+/g, ' ');

const SESSION = '--session "$ANTIGRAVITY_CONVERSATION_ID"';

describe('skills that report on the hook pass the conversation id', () => {
  it.each([
    ['health/SKILL.md', 'query.js" health'],
    ['findings/SKILL.md', 'query.js" findings'],
    ['recommend/SKILL.md', 'query.js" recommend'],
    ['setup/SKILL.md', 'intro.js"'],
    ['setup/references/finish.md', 'firstrun.js"'],
  ])('%s', (file, script) => {
    const lines = read(file)
      .split('\n')
      .filter((line) => line.startsWith('node ') && line.includes(script));
    expect(lines).toHaveLength(1);
    expect(lines[0]?.endsWith(` ${SESSION}`)).toBe(true);
  });

  it('start-light keeps it when it leaves out the surfaced count', () => {
    expect(flat('setup/references/start-light.md')).toContain(
      '`firstrun.js` with **no `--surfaced` flag**, but still with `--session`',
    );
  });
});

describe('what the skills say about the notice', () => {
  // The skills tell the model which line to look for, so it has to be the line
  // the script prints.
  it.each(['health/SKILL.md', 'setup/SKILL.md'])('%s quotes it as it is printed', (file) => {
    for (const state of ['missing', 'unknown'] as const) {
      const first = hookNotice(state)
        ?.split('\n')[0]
        ?.replace(/^! /, '')
        .split(/, so |\.$/)[0];
      expect(first).toContain("aka-antigravity's PreToolUse hook");
      expect(flat(file)).toContain(first);
    }
  });

  it('setup only promises to watch when the summary said all set', () => {
    expect(flat('setup/references/finish.md')).toContain(
      `If the summary said "You're all set", end with one warm close: "That's it — I'm watching out for Antigravity going forward."`,
    );
  });

  it('setup does not blame the hooks when only the store could not be read', () => {
    const text = flat('setup/references/finish.md');
    const store = text.indexOf('I could not read my records just now');
    expect(store).toBeGreaterThan(-1);
    expect(store).toBeLessThan(text.indexOf('I could not confirm that Antigravity runs'));
  });

  it('health does not call an empty store fine', () => {
    expect(read('health/SKILL.md')).not.toContain('nothing is wrong');
  });
});
