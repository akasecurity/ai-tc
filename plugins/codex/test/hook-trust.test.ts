import { describe, expect, it } from 'vitest';

import { isScreenCommand } from '../src/hook-trust.ts';

const SESSION = '--session "${CODEX_SESSION_ID}"';

describe('isScreenCommand', () => {
  it.each([
    `node "/p/scripts/query.js" health ${SESSION}`,
    `node "/p/scripts/query.js" findings --severity low ${SESSION}`,
    `cd /p/scripts && node query.js recommend ${SESSION}`,
    `node "/p/scripts/intro.js" "/p/.codex-plugin/plugin.json" ${SESSION}`,
    `node "/p/scripts/firstrun.js" --surfaced 1 --live-keys 0 ${SESSION}`,
  ])('matches %s', (command) => {
    expect(isScreenCommand('Bash', command)).toBe(true);
    expect(isScreenCommand('apply_patch', command)).toBe(false);
  });

  it.each([
    `node "/p/scripts/query.js" audit ${SESSION}`,
    `node "/p/scripts/myquery.js" health ${SESSION}`,
    'node "/p/scripts/query.js" health',
    'cat /p/scripts/intro.js',
  ])('does not match %s', (command) => {
    expect(isScreenCommand('Bash', command)).toBe(false);
  });

  // This runs before the scan, so a slow answer would spend the time the hook
  // has to refuse a command, and Codex runs a command whose hook timed out.
  it.each([
    ['script names', '/intro.js'],
    ['query names', '/query.js health '],
    ['spaces', ' '],
    ['flags', ' --session'],
  ])('answers at once for a long command full of %s', (_name, piece) => {
    const command = `node query.js${piece.repeat(Math.ceil(500_000 / piece.length))}`;
    const start = performance.now();
    isScreenCommand('Bash', command);
    expect(performance.now() - start).toBeLessThan(250);
  });
});
