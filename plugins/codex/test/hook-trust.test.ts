import { chmodSync, mkdtempSync, readdirSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { hookState, markScreenCommand, screenCommand } from '../src/hook-trust.ts';

const SESSION = '--session "${CODEX_SESSION_ID}"';

describe('screenCommand', () => {
  it.each([
    `node "/p/scripts/query.js" health ${SESSION}`,
    `node "/p/scripts/query.js" findings --severity low ${SESSION}`,
    `cd /p/scripts && node query.js recommend ${SESSION}`,
    `node "/p/scripts/intro.js" "/p/.codex-plugin/plugin.json" ${SESSION}`,
    `node "/p/scripts/firstrun.js" --surfaced 1 --live-keys 0 ${SESSION}`,
    `node "/p/scripts/query.js" \\\n  health ${SESSION}`,
    `node "/p/scripts/firstrun.js" --surfaced 1 \\\n  --live-keys 0 \\\n  ${SESSION}`,
    `node "/p q/it's/scripts/query.js" health ${SESSION}`,
    `NO_COLOR=1 LANG="C" node "/p/scripts/query.js" health ${SESSION}`,
    `/opt/homebrew/bin/node "/p/scripts/query.js" health ${SESSION}`,
    `# one "open quote\nnode "/p/scripts/query.js" health ${SESSION}`,
    `# show the user's health\nnode "/p/scripts/query.js" health ${SESSION}`,
    `node "C:\\p\\scripts\\query.js" health ${SESSION}`,
    'node /p/scripts/query.js health --session abc 2>&1 | cat',
    `env node "/p/scripts/query.js" health ${SESSION}`,
    `/usr/bin/env NO_COLOR=1 node "/p/scripts/query.js" health ${SESSION}`,
    `cd /p && exec node "/p/scripts/firstrun.js" --surfaced 1 ${SESSION}`,
    `LANG=C exec env NO_COLOR=1 node "/p/scripts/query.js" health ${SESSION}`,
    `node --no-warnings --max-old-space-size=512 "/p/scripts/query.js" health ${SESSION}`,
    `node --no-deprecation --trace-warnings --enable-source-maps "/p/scripts/query.js" health ${SESSION}`,
  ])('runs a screen: %s', (command) => {
    expect(screenCommand('Bash', command)).toBe('runs');
    expect(screenCommand('apply_patch', command)).toBeUndefined();
  });

  // A screen that follows one of these must not take its mark for its own.
  it.each([
    `cat /p/scripts/firstrun.js ${SESSION}`,
    `echo 'node /p/scripts/query.js health --session x'`,
    `echo "done; node /p/scripts/query.js health --session x"`,
    `printf '%s' "node /p/scripts/intro.js" ${SESSION}`,
    `echo node /p/scripts/query.js health ${SESSION}`,
    `node /p/scripts/query.js health; echo ${SESSION}`,
    'cat <<EOF\nnode /p/scripts/query.js health --session x\nEOF',
    'ls # ; node /p/scripts/query.js health --session x',
    'echo "open\nnode /p/scripts/query.js health --session x',
    `bash -lc 'node /p/scripts/query.js health --session x'`,
    `node "/p/scripts/query.js" "health" ${SESSION}`,
    `Q="/p/scripts/query.js"; node "$Q" health ${SESSION}`,
    `node "/p/scripts/query.js" audit ${SESSION}`,
    `node --check "/p/scripts/query.js" health ${SESSION}`,
    `node --print "/p/scripts/query.js" health ${SESSION}`,
    `echo env node /p/scripts/query.js health ${SESSION}`,
    `exec NO_COLOR=1 node /p/scripts/query.js health ${SESSION}`,
    `env exec node /p/scripts/query.js health ${SESSION}`,
    `node --max-old-space-size=8 /p/scripts/query.js health ${SESSION}`,
    `node --no-color /p/scripts/query.js health ${SESSION}`,
    `node --disable-warning /p/scripts/query.js health ${SESSION}`,
    `node --no-experimental-sqlite /p/scripts/query.js health ${SESSION}`,
  ])('only names one: %s', (command) => {
    expect(screenCommand('Bash', command)).toBe('names');
  });

  it.each([
    `node "/p/scripts/myquery.js" health ${SESSION}`,
    'node "/p/scripts/query.js" health',
    'cat /p/scripts/intro.js',
    'ls -la',
  ])('has nothing to do with one: %s', (command) => {
    expect(screenCommand('Bash', command)).toBeUndefined();
  });

  // This runs before the scan, so a slow answer would spend the time the hook
  // has to refuse a command, and Codex runs a command whose hook timed out.
  it('does not read a command longer than any screen command', () => {
    const command = `node /p/scripts/query.js health ${SESSION}`;
    expect(screenCommand('Bash', command.padEnd(4096))).toBe('runs');
    expect(screenCommand('Bash', command.padEnd(4097))).toBeUndefined();
  });
});

describe('hookState', () => {
  let dir = '';
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'aka-codex-marks-'));
  });
  afterEach(() => {
    chmodSync(dir, 0o700);
    removeTree(dir);
  });

  it('uses up the mark of a scanned command', () => {
    markScreenCommand(dir, 's', 'seen');
    markScreenCommand(dir, 's', 'scanned');
    expect(hookState(dir, 's')).toBe('running');
    expect(hookState(dir, 's')).toBe('unknown');
  });

  it('does not count a mark from the future', () => {
    markScreenCommand(dir, 's', 'scanned');
    const later = new Date(Date.now() + 60 * 60 * 1000);
    for (const name of readdirSync(dir)) utimesSync(join(dir, name), later, later);
    expect(hookState(dir, 's')).toBe('unknown');
  });

  it('still reads a fresh mark it is not allowed to remove', (ctx) => {
    if (process.platform === 'win32') ctx.skip('removability here is decided by POSIX mode bits');
    markScreenCommand(dir, 's', 'scanned');
    chmodSync(dir, 0o500);
    let writable = true;
    try {
      writeFileSync(join(dir, 'probe'), '');
    } catch {
      writable = false;
    }
    if (writable) ctx.skip('this user can write to a read-only directory');
    expect(hookState(dir, 's')).toBe('running');
    expect(hookState(dir, 's')).toBe('running');
  });
});
