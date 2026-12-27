// Codex keeps a plugin's hooks off until the user trusts them, and says nothing
// about it under "codex exec". These screens are run by a skill INSIDE a Codex
// session, so the PreToolUse hook sees their command first when it is on. Drives
// the REAL built scripts, with the real hooks leaving what the screens look for.
import { existsSync, mkdirSync, readdirSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { openLocalDatabase } from '@akasecurity/persistence';
import { describe, expect, it } from 'vitest';

import { runHook, tempHomeEnv, withTempHome } from '../helpers/run-hook.ts';

const SESSION_ID = '01a2a170-6005-7e93-a907-a0c02592c4ea';
const OTHER_SESSION_ID = '01a2a170-5cc6-7e20-8016-5f8dc0881ff6';
const NOTICE = "Codex left no mark of aka-codex's PreToolUse hook for this command";
const UNCHECKED = "Could not check whether Codex runs aka-codex's PreToolUse hook in this session";
const HEALTH = 'node "/plugins/aka-codex/scripts/query.js" health --session "${CODEX_SESSION_ID}"';

function hook(home: string, name: string, payload: Record<string, unknown>): string {
  const cwd = join(home, 'project');
  mkdirSync(cwd, { recursive: true });
  const result = runHook(name, JSON.stringify({ cwd, ...payload }), { env: tempHomeEnv(home) });
  expect(result.status).toBe(0);
  return result.stdout;
}

function sessionStart(home: string, sessionId: string): void {
  hook(home, 'session-start', {
    session_id: sessionId,
    hook_event_name: 'SessionStart',
    source: 'startup',
  });
}

function preToolUse(home: string, sessionId: string, command = HEALTH): string {
  return hook(home, 'pre-tool-use', {
    session_id: sessionId,
    hook_event_name: 'PreToolUse',
    tool_name: 'Bash',
    tool_input: { command },
  });
}

function blockSecrets(home: string): void {
  // The first run installs the packs, so there is a policy to set.
  preToolUse(home, SESSION_ID, 'ls -la');
  const db = openLocalDatabase(join(home, '.aka', 'data'));
  try {
    db.installedPacks.setPolicy('aka', 'secrets', 'block');
  } finally {
    db.close();
  }
}

/** Makes everything the hooks left look as if it was left three minutes ago. */
function age(home: string): void {
  const data = join(home, '.aka', 'data');
  const then = new Date(Date.now() - 3 * 60 * 1000);
  for (const name of readdirSync(data)) utimesSync(join(data, name), then, then);
}

const SURFACES = [
  { name: 'health', script: 'query', args: ['health'], body: 'Setup health' },
  { name: 'findings', script: 'query', args: ['findings'], body: 'No findings recorded yet' },
  { name: 'recommend', script: 'query', args: ['recommend'], body: 'No recommendations yet' },
  { name: 'setup intro', script: 'intro', args: ['no-manifest.json'], body: 'AKA Security' },
  { name: 'setup summary', script: 'firstrun', args: [], body: 'Try:' },
] as const;

describe.each(SURFACES)('$name says when the hooks are not on', (surface) => {
  function show(home: string, session: readonly string[] = ['--session', SESSION_ID]): string {
    const result = runHook(surface.script, '', {
      args: [...surface.args, ...session],
      env: tempHomeEnv(home),
    });
    expect(result.status).toBe(0);
    // Its own content is there either way, so an absent notice is a decision
    // and not a script that printed nothing.
    expect(result.stdout).toContain(surface.body);
    return result.stdout;
  }

  it('names /hooks when nothing has ever run on this machine', () => {
    withTempHome((home) => {
      const out = show(home);
      expect(out).toContain(NOTICE);
      expect(out).toContain('/hooks');
    });
  });

  it('is quiet when PreToolUse has just seen the command', () => {
    withTempHome((home) => {
      preToolUse(
        home,
        SESSION_ID,
        `node "/plugins/aka-codex/scripts/${surface.script}.js" ${surface.args.join(' ')} --session "\${CODEX_SESSION_ID}"`,
      );
      const out = show(home);
      expect(out).not.toContain(NOTICE);
      expect(out).not.toContain(UNCHECKED);
    });
  });

  it('says so when only another session ran them', () => {
    withTempHome((home) => {
      preToolUse(home, OTHER_SESSION_ID);
      expect(show(home)).toContain(NOTICE);
    });
  });

  it('could not check when Codex gave no session id', () => {
    withTempHome((home) => {
      preToolUse(home, SESSION_ID);
      for (const session of [[], ['--session', '']]) {
        const out = show(home, session);
        expect(out).toContain(UNCHECKED);
        expect(out).not.toContain(NOTICE);
      }
    });
  });
});

function health(home: string): string {
  const result = runHook('query', '', {
    args: ['health', '--session', SESSION_ID],
    env: tempHomeEnv(home),
  });
  expect(result.status).toBe(0);
  return result.stdout;
}

describe('the health score', () => {
  function expectNoScore(out: string): void {
    expect(out).not.toMatch(/\/ ?100/);
    expect(out).not.toContain('Scan coverage');
  }

  it('is given when PreToolUse has just seen the command', () => {
    withTempHome((home) => {
      preToolUse(home, SESSION_ID);
      const out = health(home);
      expect(out).toMatch(/health \d+\/100/);
      expect(out).toContain('Scan coverage');
      expect(out).not.toContain('hooks not');
    });
  });

  // Trust is given per hook.
  it('is not given when SessionStart ran and PreToolUse did not', () => {
    withTempHome((home) => {
      sessionStart(home, SESSION_ID);
      const out = health(home);
      expect(out).toContain(NOTICE);
      expect(out).toContain('PreToolUse hook left no mark');
      expectNoScore(out);
    });
  });

  // The setup skill imports past sessions, the running one included, and writes
  // the same row a SessionStart hook does.
  it('is not given on the strength of an imported session', () => {
    withTempHome((home) => {
      const at = (secondsAgo: number): string =>
        new Date(Date.now() - secondsAgo * 1000).toISOString();
      const cwd = join(home, 'project');
      const dir = join(home, '.codex', 'sessions', '2026', '06', '20');
      mkdirSync(dir, { recursive: true });
      writeFileSync(
        join(dir, `rollout-${SESSION_ID}.jsonl`),
        [
          {
            timestamp: at(60),
            type: 'session_meta',
            payload: { session_id: SESSION_ID, id: SESSION_ID, timestamp: at(60), cwd },
          },
          { timestamp: at(59), type: 'turn_context', payload: { turn_id: 't', cwd, model: 'm' } },
          {
            timestamp: at(58),
            type: 'event_msg',
            payload: {
              type: 'token_count',
              info: { last_token_usage: { input_tokens: 10, output_tokens: 5 } },
            },
          },
        ]
          .map((entry) => JSON.stringify(entry))
          .join('\n'),
      );
      const env = tempHomeEnv(home);
      expect(runHook('onboard', '', { args: ['--historical', 'full'], env }).status).toBe(0);
      expect(runHook('backfill', '', { env }).status).toBe(0);
      // The import did write a row for this session that names Codex.
      const db = new DatabaseSync(join(home, '.aka', 'data', 'aka.db'));
      try {
        const row = db
          .prepare("SELECT attributes FROM audit_events WHERE event_type = 'session' AND id = ?")
          .get(SESSION_ID);
        expect(row?.attributes).toContain('codex');
      } finally {
        db.close();
      }

      const out = health(home);
      expect(out).toContain(NOTICE);
      expectNoScore(out);
    });
  });

  // Codex keeps the session id on resume, and an update can take trust away. One
  // sighting is good for one screen, however soon the next one follows.
  it('is not given twice for one command that PreToolUse saw', () => {
    withTempHome((home) => {
      preToolUse(home, SESSION_ID);
      expect(health(home)).toMatch(/health \d+\/100/);
      const out = health(home);
      expect(out).toContain(UNCHECKED);
      expectNoScore(out);
      preToolUse(home, SESSION_ID);
      expect(health(home)).toMatch(/health \d+\/100/);
    });
  });

  it('is given when the command names the script without its folder', () => {
    withTempHome((home) => {
      preToolUse(
        home,
        SESSION_ID,
        'cd /plugins/aka-codex/scripts && node query.js health --session "$CODEX_SESSION_ID"',
      );
      expect(health(home)).toMatch(/health \d+\/100/);
    });
  });

  // The hook looks for a screen command before it scans. Codex runs a command
  // whose hook timed out, so text in the command must not be able to slow that.
  it('a long command full of script names is still refused', () => {
    withTempHome((home) => {
      blockSecrets(home);
      const key = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
      const answer = preToolUse(home, SESSION_ID, `: ${key} ${'/intro.js'.repeat(55_000)}`);
      expect(answer).toContain('"permissionDecision":"deny"');
    });
  });

  // A refused command never runs, so its sighting would be left for a later one.
  it('is not given on the strength of a command the hook refused', () => {
    withTempHome((home) => {
      blockSecrets(home);
      const key = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
      const refused = preToolUse(home, SESSION_ID, `${HEALTH} # ${key}`);
      expect(refused).toContain('"permissionDecision":"deny"');
      const out = health(home);
      expect(out).toContain(UNCHECKED);
      expectNoScore(out);
    });
  });

  it('is not given when the sighting cannot be read', () => {
    withTempHome((home) => {
      preToolUse(home, SESSION_ID);
      const data = join(home, '.aka', 'data');
      const mark = readdirSync(data).find((name) => name.startsWith('.codex-screen-scanned'));
      expect(mark).toBeDefined();
      rmSync(join(data, mark ?? ''));
      mkdirSync(join(data, mark ?? ''));
      const out = health(home);
      expect(out).toContain(UNCHECKED);
      expectNoScore(out);
    });
  });

  it('is not given on the strength of a sighting that is three minutes old', () => {
    withTempHome((home) => {
      preToolUse(home, SESSION_ID);
      age(home);
      const out = health(home);
      expect(out).toContain(UNCHECKED);
      expect(out).toContain('PreToolUse hook not checked');
      expectNoScore(out);
    });
  });

  // None of these reads the sighting, so one of them must not leave it for a
  // health command that comes later, when the hooks may be off.
  it.each([
    'ls -la',
    'node "/plugins/aka-codex/scripts/query.js" audit',
    'node "/plugins/aka-codex/scripts/query.js" tokens',
    'cat /plugins/aka-codex/scripts/firstrun.js',
  ])('is not given when PreToolUse saw only: %s', (command) => {
    withTempHome((home) => {
      preToolUse(home, SESSION_ID, command);
      const out = health(home);
      expect(out).toContain(NOTICE);
      expectNoScore(out);
    });
  });

  // These name a screen and do not run one in a way the hook knows. It was on, so
  // the screen must not say that it was not, and gives no score.
  it.each([
    'cat /plugins/aka-codex/scripts/firstrun.js --session x',
    "echo 'node /plugins/aka-codex/scripts/query.js health --session x'",
    "bash -lc 'node /plugins/aka-codex/scripts/query.js health --session x'",
  ])('could not be checked when PreToolUse saw only: %s', (command) => {
    withTempHome((home) => {
      preToolUse(home, SESSION_ID, command);
      const out = health(home);
      expect(out).toContain(UNCHECKED);
      expect(out).not.toContain(NOTICE);
      expectNoScore(out);
    });
  });

  // The hook is on, but without its store it lets the command through unscanned.
  it('is not given when the hook ran and could not scan', () => {
    withTempHome((home) => {
      mkdirSync(join(home, '.aka', 'data', 'aka.db'), { recursive: true });
      preToolUse(home, SESSION_ID);
      const out = health(home);
      expect(out).toContain(UNCHECKED);
      expect(out).not.toContain(NOTICE);
      expectNoScore(out);
    });
  });
});

// Codex's sandbox can keep a command from creating the store. The report cannot
// be drawn then, and "it populates as you use Codex" alone would hide the reason
// there is nothing to read.
it.each([
  { name: 'health', script: 'query', args: ['health'] },
  { name: 'the setup intro', script: 'intro', args: ['no-manifest.json'] },
  { name: 'the setup summary', script: 'firstrun', args: ['--surfaced', '1'] },
])('$name still says so when the store cannot be created', ({ script, args }) => {
  withTempHome((home) => {
    writeFileSync(join(home, '.aka'), 'a file where the data folder belongs');
    const result = runHook(script, '', {
      args: [...args, '--session', SESSION_ID],
      env: tempHomeEnv(home),
    });
    expect(result.status).toBe(0);
    expect(result.stdout).toContain(NOTICE);
  });
});

it('a screen without a health score does not talk about hooks when the store is unreadable', () => {
  withTempHome((home) => {
    writeFileSync(join(home, '.aka'), 'a file where the data folder belongs');
    const result = runHook('query', '', { args: ['tokens'], env: tempHomeEnv(home) });
    expect(result.status).toBe(0);
    const out = result.stdout;
    expect(out).toContain('AKA could not read your data yet');
    expect(out).not.toContain('aka-codex');
  });
});

it('the setup intro does not create a store just to look', () => {
  withTempHome((home) => {
    const result = runHook('intro', '', {
      args: ['no-manifest.json', '--session', SESSION_ID],
      env: tempHomeEnv(home),
    });
    expect(result.status).toBe(0);
    expect(existsSync(join(home, '.aka', 'data', 'aka.db'))).toBe(false);
  });
});
