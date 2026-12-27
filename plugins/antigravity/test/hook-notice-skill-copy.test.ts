import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { hookNotice } from '../src/hook-notice.ts';
import { renderCategoriesTuned, STORE_UNAVAILABLE_NOTE_WITH_NOTICE } from '../src/render.ts';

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

  it.each(['findings/SKILL.md', 'health/SKILL.md', 'recommend/SKILL.md'])(
    '%s says how PowerShell names the conversation id',
    (file) => {
      expect(flat(file)).toContain(
        '`$env:ANTIGRAVITY_CONVERSATION_ID` for `$ANTIGRAVITY_CONVERSATION_ID`',
      );
    },
  );

  it('setup does not say the card ends with the first line of the notice', () => {
    expect(flat('setup/SKILL.md')).toContain(
      `If the card says "aka-antigravity's PreToolUse hook left no mark`,
    );
  });

  it('setup looks for unread records first, whatever the summary says about the hook', () => {
    const text = flat('setup/references/finish.md');
    expect(STORE_UNAVAILABLE_NOTE_WITH_NOTICE).toContain("I couldn't check my records just now");
    expect(text).toContain(`If the summary said "I couldn't check my records just now"`);
    expect(text).not.toContain('nothing about the PreToolUse hook');
    // Every write that saves the settings on some path of the wizard.
    expect(renderCategoriesTuned(8)).toContain('✓ Set all');
    expect(text).toContain(
      'only if a write on this run printed its `✓ Set all` line: `apply-suppressions.js --confirmed`, `onboard.js --floor` or `onboard.js --posture`',
    );
    const store = text.indexOf('I could not read my records just now');
    expect(store).toBeGreaterThan(-1);
    expect(store).toBeLessThan(text.indexOf('I could not confirm that Antigravity runs'));
  });

  // A write can fail on a damaged store, so no scripted close may claim it on its own.
  it('neither close that names the settings calls them saved without a write', () => {
    const text = flat('setup/references/finish.md');
    expect(text).not.toMatch(/close with:? "Your settings are saved/i);
    for (const rest of [
      'I could not read my records just now',
      'I could not confirm that Antigravity runs the aka-antigravity hooks',
    ]) {
      const at = text.indexOf(rest);
      expect(text.slice(at, at + 300)).toContain('"Your settings were not saved." if none did');
    }
  });

  it('health does not call an empty store fine', () => {
    expect(read('health/SKILL.md')).not.toContain('nothing is wrong');
  });
});
