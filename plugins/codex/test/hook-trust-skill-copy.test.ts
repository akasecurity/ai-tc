import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { hookNotice } from '../src/hook-trust.ts';

// The scripts can only tell whether hooks ran if the skill hands them the
// session id, so the command line in each SKILL.md is half of the feature.
function skill(name: string): string {
  return readFileSync(
    fileURLToPath(new URL(`../skills/${name}/SKILL.md`, import.meta.url)),
    'utf8',
  );
}

describe('skills that report on hooks pass the Codex session id', () => {
  it.each(['health', 'findings', 'recommend'])('%s', (name) => {
    const line = skill(name)
      .split('\n')
      .find((l) => l.startsWith(`node "\${PLUGIN_ROOT}/scripts/query.js" ${name}`));
    expect(line).toContain('--session "${CODEX_SESSION_ID}"');
  });

  it('setup', () => {
    expect(skill('setup')).toContain(
      'node "${PLUGIN_ROOT}/scripts/intro.js" "${PLUGIN_ROOT}/.codex-plugin/plugin.json" --session "${CODEX_SESSION_ID}"',
    );
  });

  // The skills tell the model which line to look for, so it has to be the line
  // the script prints.
  it.each(['health', 'setup'])('%s quotes the notices as they are printed', (name) => {
    const text = skill(name).replace(/\s+/g, ' ');
    for (const state of ['missing', 'unknown'] as const) {
      const first = hookNotice(state)
        ?.split('\n')[0]
        ?.replace(/^! /, '')
        .split(/, so |\.$/)[0];
      expect(first).toContain("aka-codex's PreToolUse hook");
      expect(text).toContain(first);
    }
  });

  // Codex turns every hook of the plugin off after an update, not only a changed one.
  it('the notice and the setup skill say that an update can turn the hooks off', () => {
    expect(hookNotice('missing')?.replace(/\s+/g, ' ')).toContain(
      'Codex keeps hooks off until you trust them, and an update of the plugin can turn them off again.',
    );
    expect(skill('setup').replace(/\s+/g, ' ')).toContain(
      'the user has most likely not trusted the hooks yet, or an update turned them off again.',
    );
  });

  it('setup summary', () => {
    expect(skill('setup')).toContain(
      'node "${PLUGIN_ROOT}/scripts/firstrun.js" --surfaced <count> --live-keys <count> --session "${CODEX_SESSION_ID}"',
    );
  });

  it('setup only promises to watch when the summary said all set', () => {
    const text = skill('setup').replace(/\s+/g, ' ');
    expect(text).toContain(
      `If the summary said "You're all set", end with one warm close: "That's it — I'm watching out for Codex going forward."`,
    );
  });

  it('health no longer calls an empty store fine', () => {
    expect(skill('health')).not.toContain('nothing is wrong');
  });
});
