// The screens that say whether Antigravity runs the PreToolUse hook, driven through
// the REAL built scripts, with the built hooks leaving what the screens look for.
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { openLocalDatabase } from '@akasecurity/persistence';
import { describe, expect, it } from 'vitest';

import { withTempHome } from '../helpers/run-hook.ts';

const SCRIPTS = fileURLToPath(new URL('../../scripts/', import.meta.url));
const CONVERSATION = '4f6c2a8e-55b1-4c0e-9d0f-0a3b1f1f7a10';
const OTHER_CONVERSATION = '9f1f0b7c-3d1e-4a52-8f49-6f2f7b2f0c11';
const NOTICE = "aka-antigravity's PreToolUse hook left no mark for this command";
const UNCHECKED =
  "Could not check whether Antigravity runs aka-antigravity's PreToolUse hook in this session";
const SESSION = '--session "$ANTIGRAVITY_CONVERSATION_ID"';
const HEALTH = `node "/p/aka-antigravity/scripts/query.js" health ${SESSION}`;
// Composed at runtime so the repo's own secret scanning doesn't flag this file.
const KEY = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');

function run(home: string, script: string, args: readonly string[], stdin = ''): string {
  const result = spawnSync(process.execPath, [join(SCRIPTS, `${script}.js`), ...args], {
    input: stdin,
    encoding: 'utf8',
    env: { HOME: home, USERPROFILE: home },
  });
  expect(result.status).toBe(0);
  return result.stdout;
}

function preToolUse(home: string, command = HEALTH, conversationId = CONVERSATION): unknown {
  const payload = {
    toolCall: { name: 'run_command', args: { CommandLine: command } },
    conversationId,
    stepIdx: 0,
    workspacePaths: [home],
  };
  return JSON.parse(run(home, 'pre-tool-use', [], JSON.stringify(payload)));
}

const health = (home: string): string => run(home, 'query', ['health', '--session', CONVERSATION]);

function expectNoScore(out: string): void {
  expect(out).not.toMatch(/\/ ?100/);
  expect(out).not.toContain('Scan coverage');
}

const SCREENS = [
  { name: 'health', script: 'query', args: ['health'], body: 'Setup health' },
  { name: 'findings', script: 'query', args: ['findings'], body: 'No findings recorded yet' },
  { name: 'recommend', script: 'query', args: ['recommend'], body: 'No recommendations yet' },
  { name: 'setup intro', script: 'intro', args: ['no-manifest.json'], body: 'AKA Security' },
  { name: 'setup summary', script: 'firstrun', args: [], body: 'Try:' },
] as const;

describe.each(SCREENS)('$name', ({ script, args, body }) => {
  const show = (home: string, session: readonly string[] = ['--session', CONVERSATION]): string => {
    const out = run(home, script, [...args, ...session]);
    // Its own content is there either way, so an absent notice is a decision and
    // not a script that printed nothing.
    expect(out).toContain(body);
    return out;
  };

  it('says so when the hook has never run', () => {
    withTempHome((home) => {
      expect(show(home)).toContain(NOTICE);
    });
  });

  it('is quiet when the hook has just let its command run', () => {
    withTempHome((home) => {
      const command = `node "/p/scripts/${script}.js" ${args.join(' ')} ${SESSION}`;
      expect(preToolUse(home, command)).toEqual({ decision: 'allow' });
      const out = show(home);
      expect(out).not.toContain(NOTICE);
      expect(out).not.toContain(UNCHECKED);
    });
  });

  it('says so when the hook ran only in another conversation', () => {
    withTempHome((home) => {
      preToolUse(home, HEALTH, OTHER_CONVERSATION);
      expect(show(home)).toContain(NOTICE);
    });
  });

  it('could not check without a conversation id', () => {
    withTempHome((home) => {
      preToolUse(home);
      for (const session of [[], ['--session', '']]) {
        expect(show(home, session)).toContain(UNCHECKED);
      }
    });
  });
});

describe('the health score', () => {
  it('is given once for each command the hook let run', () => {
    withTempHome((home) => {
      preToolUse(home);
      const first = health(home);
      expect(first).toMatch(/health \d+\/100/);
      expect(first).toContain('Scan coverage');
      const second = health(home);
      expect(second).toContain(UNCHECKED);
      expectNoScore(second);
    });
  });

  it('is not given when PreInvocation ran and PreToolUse did not', () => {
    withTempHome((home) => {
      const payload = { conversationId: CONVERSATION, workspacePaths: [home], invocationNum: 0 };
      run(home, 'pre-invocation', [], JSON.stringify(payload));
      expect(existsSync(join(home, '.aka', 'data', 'aka.db'))).toBe(true);
      const out = health(home);
      expect(out).toContain(NOTICE);
      expect(out).toContain('PreToolUse hook left no mark');
      expectNoScore(out);
    });
  });

  // A refused command never runs, so its mark would be left for a later one.
  it('is not given on the strength of a command the hook refused', () => {
    withTempHome((home) => {
      // The first run installs the packs, so there is a policy to set.
      preToolUse(home, 'ls -la');
      const db = openLocalDatabase(join(home, '.aka', 'data'));
      try {
        db.installedPacks.setPolicy('aka', 'secrets', 'block');
      } finally {
        db.close();
      }
      expect(preToolUse(home, `${HEALTH} # ${KEY}`)).toMatchObject({ decision: 'deny' });
      const out = health(home);
      expect(out).toContain(UNCHECKED);
      expectNoScore(out);
    });
  });

  it('is not given on the strength of a mark that is three minutes old', () => {
    withTempHome((home) => {
      preToolUse(home);
      const data = join(home, '.aka', 'data');
      const then = new Date(Date.now() - 3 * 60 * 1000);
      for (const name of readdirSync(data)) utimesSync(join(data, name), then, then);
      const out = health(home);
      expect(out).toContain(UNCHECKED);
      expect(out).toContain('PreToolUse hook not checked');
      expectNoScore(out);
    });
  });
});

it('the setup intro does not create a store just to look', () => {
  withTempHome((home) => {
    run(home, 'intro', ['no-manifest.json', '--session', CONVERSATION]);
    expect(existsSync(join(home, '.aka', 'data', 'aka.db'))).toBe(false);
  });
});

// The answer to the host does not depend on the marks.
it('the hook answers a screen command when its marks cannot be written', () => {
  withTempHome((home) => {
    writeFileSync(join(home, '.aka'), 'a file where the data folder belongs');
    expect(preToolUse(home)).toEqual({ decision: 'allow' });
    expect(readFileSync(join(home, '.aka'), 'utf8')).toContain('a file');
  });
});
