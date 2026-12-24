import type * as NodeFs from 'node:fs';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { leaveScreenMark, screenCommand, screenHookState, sessionArg } from '../src/index.ts';

const SESSION = '--session "$SESSION_ID"';

// Runs once, between a look at a mark and what follows it: the place where a second
// screen, started at the same moment, gets in.
const between = vi.hoisted(() => ({ run: undefined as (() => void) | undefined }));
vi.mock('node:fs', async (importActual) => {
  const actual = await importActual<typeof NodeFs>();
  return {
    ...actual,
    statSync: ((...args: Parameters<typeof actual.statSync>) => {
      const found = actual.statSync(...args);
      const run = between.run;
      between.run = undefined;
      run?.();
      return found;
    }) as typeof actual.statSync,
  };
});

describe('screenCommand', () => {
  it.each([
    `node "/p/scripts/query.js" health ${SESSION}`,
    `node "/p/scripts/query.js" findings --severity low ${SESSION}`,
    `node "/p/scripts/intro.js" "/p/plugin.json" ${SESSION}`,
    `node "/p/scripts/firstrun.js" --surfaced 1 \\\n  --live-keys 0 ${SESSION}`,
    `# show the user's health\nnode "/p/scripts/query.js" health ${SESSION}`,
    `/usr/bin/env NO_COLOR=1 node --no-warnings "/p/scripts/query.js" recommend ${SESSION}`,
  ])('runs a screen: %s', (command) => {
    expect(screenCommand(command)).toBe('runs');
  });

  it.each([
    `cat /p/scripts/firstrun.js ${SESSION}`,
    `echo 'node /p/scripts/query.js health --session x'`,
    'cat <<EOF\nnode /p/scripts/query.js health --session x\nEOF',
    'echo "open\nnode /p/scripts/query.js health --session x',
    `node "/p/scripts/query.js" audit ${SESSION}`,
  ])('only names one: %s', (command) => {
    expect(screenCommand(command)).toBe('names');
  });

  it.each([
    `node "/p/scripts/myquery.js" health ${SESSION}`,
    'node "/p/scripts/query.js" health',
    undefined,
    7,
  ])('has nothing to do with one: %s', (command) => {
    expect(screenCommand(command)).toBeUndefined();
  });

  it('does not read a command longer than any screen command', () => {
    const command = `node /p/scripts/query.js health ${SESSION}`;
    expect(screenCommand(command.padEnd(4096))).toBe('runs');
    expect(screenCommand(command.padEnd(4097))).toBeUndefined();
  });
});

describe('sessionArg', () => {
  it('reads the id after --session', () => {
    expect(sessionArg(['health', '--session', ' abc '])).toBe('abc');
  });

  it.each([[[]], [['--session']], [['--session', '']], [['--session', ' ']]])(
    'has no id in %j',
    (argv) => {
      expect(sessionArg(argv)).toBeUndefined();
    },
  );
});

describe('the marks of a session', () => {
  let dir = '';
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'aka-screen-marks-'));
  });
  afterEach(() => {
    removeTree(dir);
  });

  const setTimes = (msFromNow: number): void => {
    const at = new Date(Date.now() + msFromNow);
    for (const name of readdirSync(dir)) utimesSync(join(dir, name), at, at);
  };

  it('are named after the host, so two hosts do not read each other', () => {
    leaveScreenMark(dir, 'one', 's', 'seen');
    leaveScreenMark(dir, 'one', 's', 'scanned');
    expect(readdirSync(dir).sort()).toEqual(['.one-screen-scanned-s', '.one-screen-seen-s']);
    expect(screenHookState(dir, 'two', 's')).toBe('missing');
    expect(screenHookState(dir, 'one', 'other')).toBe('missing');
    expect(screenHookState(dir, 'one', undefined)).toBe('unknown');
  });

  it('are used up by one screen', () => {
    leaveScreenMark(dir, 'one', 's', 'seen');
    leaveScreenMark(dir, 'one', 's', 'scanned');
    expect(screenHookState(dir, 'one', 's')).toBe('running');
    expect(screenHookState(dir, 'one', 's')).toBe('unknown');
  });

  it('answer for one of two screens that find the same mark', () => {
    leaveScreenMark(dir, 'one', 's', 'scanned');
    let other: string | undefined;
    between.run = () => {
      other = screenHookState(dir, 'one', 's');
    };
    const first = screenHookState(dir, 'one', 's');
    expect([other, first]).toEqual(['running', 'unknown']);
  });

  it('say nothing certain when the command was seen and not scanned', () => {
    leaveScreenMark(dir, 'one', 's', 'seen');
    expect(screenHookState(dir, 'one', 's')).toBe('unknown');
  });

  it.each([
    ['one minute old', -60_000, 'running'],
    ['three minutes old', -180_000, 'unknown'],
    ['an hour ahead', 3_600_000, 'unknown'],
  ])('that are %s', (_name, age, state) => {
    leaveScreenMark(dir, 'one', 's', 'scanned');
    setTimes(age);
    expect(screenHookState(dir, 'one', 's')).toBe(state);
  });

  it('count while they are fresh when they cannot be removed', (ctx) => {
    if (process.platform === 'win32') ctx.skip('removability here is decided by POSIX mode bits');
    leaveScreenMark(dir, 'one', 's', 'scanned');
    chmodSync(dir, 0o500);
    try {
      let writable = true;
      try {
        writeFileSync(join(dir, 'probe'), '');
      } catch {
        writable = false;
      }
      if (writable) ctx.skip('this user can write to a read-only directory');
      expect(screenHookState(dir, 'one', 's')).toBe('running');
      expect(screenHookState(dir, 'one', 's')).toBe('running');
    } finally {
      chmodSync(dir, 0o700);
    }
  });

  it('are not read from a folder of that name, nor below a file', () => {
    mkdirSync(join(dir, '.one-screen-scanned-s'));
    expect(screenHookState(dir, 'one', 's')).toBe('unknown');
    const file = join(dir, 'file');
    writeFileSync(file, '');
    expect(() => {
      leaveScreenMark(file, 'one', 's', 'seen');
    }).not.toThrow();
  });
});
