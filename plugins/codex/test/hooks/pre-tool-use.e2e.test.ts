import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

import { openLocalDatabase } from '@akasecurity/persistence';
import { describe, expect, it } from 'vitest';

import { denyPointerMessage } from '../../src/hooks/pre-tool-use-decision.ts';
import { withTempHome } from '../helpers/run-hook.ts';

const HERE = dirname(fileURLToPath(import.meta.url));
// test/hooks -> plugins/codex
const PLUGIN_ROOT = join(HERE, '..', '..');
// The built entry (built before tests run — turbo's test task depends on
// build). Driving it proves the emit ORDER, not just the exported decision.
const HOOK_SCRIPT = join(PLUGIN_ROOT, 'scripts', 'pre-tool-use.js');

interface HookRun {
  stdout: string;
  stderr: string;
  status: number;
}

// Drive the real built hook against a throwaway ~/.aka home, feeding a Codex
// PreToolUse payload on stdin. process.execPath is an absolute node path, so
// the child needs no host PATH and inherits no ambient environment.
function runHook(home: string, payload: unknown): HookRun {
  const run = spawnSync(process.execPath, [HOOK_SCRIPT], {
    env: { HOME: home, USERPROFILE: home },
    input: JSON.stringify(payload),
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
  return { stdout: run.stdout, stderr: run.stderr, status: run.status ?? 1 };
}

// A shape-valid vault pointer, never a minted one: 'secret' is a real
// DetectionCategory and the three base32 segments carry the pinned widths
// (2-char key version, 26-char pointer id, 16-char tag), so it matches
// POINTER_TOKEN_PATTERN without any vault row existing anywhere.
const POINTER = `[[aka:secret:AA.${'A'.repeat(26)}.${'A'.repeat(16)}]]`;

// Replace the store the hook reads with unreadable bytes: not the
// "SQLite format 3\0" header, so the first PRAGMA on open fails SQLITE_NOTADB.
// The pointer deny below must fire anyway — it is decided BEFORE the store is
// opened — while the secret scan cannot run and must fail open.
function corruptStore(home: string): void {
  const dataDir = join(home, '.aka', 'data');
  mkdirSync(dataDir, { recursive: true });
  writeFileSync(join(dataDir, 'aka.db'), 'AKA corrupt-store fixture — not a database\n'.repeat(64));
}

function submitBash(home: string, command: string): HookRun {
  return runHook(home, {
    tool_name: 'Bash',
    tool_input: { command },
    session_id: 'sess-pointer-deny',
    cwd: '/tmp',
    hook_event_name: 'PreToolUse',
  });
}

describe('pre-tool-use built hook — the pointer deny precedes the store open', () => {
  it('denies a Bash command carrying a pointer even when the store cannot open', () => {
    withTempHome((home) => {
      corruptStore(home);
      const run = submitBash(home, `echo ${POINTER}`);
      expect(run.status).toBe(0);
      const payload = JSON.parse(run.stdout) as {
        hookSpecificOutput?: { permissionDecision?: string; permissionDecisionReason?: string };
      };
      expect(payload.hookSpecificOutput?.permissionDecision).toBe('deny');
      expect(payload.hookSpecificOutput?.permissionDecisionReason).toBe(denyPointerMessage('Bash'));
      // A deny that depended on the store would have degraded to the
      // store-unavailable warning instead — its absence pins the ordering.
      expect(run.stdout).not.toContain('OFF for this session');
    }, 'aka-codex-ptu-pointer-');
  });

  it('stays fail-open on a clean command over the same corrupt store — never a deny', () => {
    withTempHome((home) => {
      corruptStore(home);
      const run = submitBash(home, 'echo hello');
      expect(run.status).toBe(0);
      expect(run.stdout).not.toContain('"permissionDecision":"deny"');
      expect(run.stdout).not.toContain('"decision":"block"');
    }, 'aka-codex-ptu-failopen-');
  });
});

// The arguments of an MCP call leave for whatever server is on the other end, so
// they are scanned before the call, as the shell command is.
describe('pre-tool-use built hook — MCP arguments', () => {
  const RECORDED = JSON.parse(
    readFileSync(join(HERE, '..', 'fixtures', 'hooks', 'mcp.pre-tool-use.json'), 'utf8'),
  ) as Record<string, unknown>;
  // Composed at runtime so the repo's own secret scanning doesn't flag this file.
  const KEY = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');

  function submitMcp(home: string, input: unknown): HookRun {
    const cwd = join(home, 'project');
    mkdirSync(cwd, { recursive: true });
    return runHook(home, { ...RECORDED, cwd, tool_input: input });
  }

  /** Everything the hook recorded, as text. */
  function auditRows(home: string): string {
    const db = new DatabaseSync(join(home, '.aka', 'data', 'aka.db'), { readOnly: true });
    try {
      return JSON.stringify(db.prepare('SELECT * FROM audit_events').all());
    } finally {
      db.close();
    }
  }

  function setPolicy(home: string, policy: 'block' | 'redact'): void {
    // The first run installs the packs, so there is a policy to set.
    submitMcp(home, { text: 'hello' });
    const db = openLocalDatabase(join(home, '.aka', 'data'));
    try {
      db.installedPacks.setPolicy('aka', 'secrets', policy);
    } finally {
      db.close();
    }
  }

  it.each([
    ['a value', { text: `token ${KEY}` }],
    ['a nested value', { deep: { a: ['x', `token ${KEY}`] } }],
    ['an object key', { deep: { [KEY]: true } }],
  ])('denies the call under a block policy: %s', (_name, input) => {
    withTempHome((home) => {
      setPolicy(home, 'block');
      const run = submitMcp(home, input);
      expect(run.status).toBe(0);
      expect(run.stdout).toContain('"permissionDecision":"deny"');
      expect(run.stdout).toContain('mcp__echo__say call');
      expect(run.stdout).not.toContain(KEY);
      expect(run.stderr).toBe('');
      // The finding is recorded, with the key masked.
      const rows = auditRows(home);
      expect(rows).toContain('mcp__echo__say');
      expect(rows).not.toContain(KEY);
    });
  });

  // What an argument means is the server's business, so none is rewritten: a
  // redact follows the workspace's fallback, as it does for a shell command.
  it('never rewrites an argument under a redact policy', () => {
    withTempHome((home) => {
      setPolicy(home, 'redact');
      const run = submitMcp(home, { text: `token ${KEY}` });
      expect(run.status).toBe(0);
      expect(run.stdout).toContain('AKA flagged sensitive content in mcp__echo__say input');
      expect(run.stdout).not.toContain('updatedInput');
    });
  });

  it('says nothing about clean arguments', () => {
    withTempHome((home) => {
      setPolicy(home, 'block');
      const run = submitMcp(home, { text: 'hello', deep: { a: ['world'] }, n: 3 });
      expect(run).toEqual({ stdout: '', stderr: '', status: 0 });
      // Only what was flagged is recorded: clean arguments leave no trace.
      expect(auditRows(home)).not.toContain('world');
    });
  });

  // Codex runs a call whose hook timed out after 10 s, whatever was found.
  it('still denies when the arguments take longer to scan than the hook has', () => {
    withTempHome((home) => {
      setPolicy(home, 'block');
      const url = 'https://user:pass@example.com/ ';
      const dense = url.repeat(Math.floor(2_490 / url.length));
      const run = submitMcp(home, { text: `token ${KEY}`, a: Array(1_900).fill(dense) });
      expect(run.stdout).toContain('"permissionDecision":"deny"');
      expect(run.stdout).toContain('secrets/aws-access-key');
      expect(run.stderr).toBe('');
    });
  });

  it('refuses a call it could not scan in time, also when nothing in it is blocked', () => {
    withTempHome((home) => {
      const url = 'https://user:pass@example.com/ ';
      const run = submitMcp(home, {
        a: Array(1_900).fill(url.repeat(Math.floor(2_490 / url.length))),
      });
      expect(run.stdout).toContain('"permissionDecision":"deny"');
      expect(run.stdout).toContain('too large for AKA to scan within the time limit');
      expect(run.stderr).toBe('');
    });
  });

  it('denies a call that carries a vault pointer', () => {
    withTempHome((home) => {
      const run = submitMcp(home, { deep: { a: [POINTER] } });
      expect(run.stdout).toContain('"permissionDecision":"deny"');
      expect(run.stdout).toContain('A vault pointer in a mcp__echo__say call');
      expect(run.stderr).toBe('');
    });
  });
});
