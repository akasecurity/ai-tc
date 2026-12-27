/**
 * CLAUDE.md's first principle: the plugin must never break a user's Claude
 * session. Every one of the five hook entry points wraps main() in a
 * try/catch that falls back to writing nothing and exiting 0 — "allow" is
 * silence, not a JSON decision. This suite drives the REAL built scripts
 * (via runHook, from test/helpers/run-hook.ts) through the malformed-input
 * and unavailable-store matrix the fail-open contract exists for, plus a
 * regression pin on the wire protocol itself: no hook shape ever carries an
 * `action` key (that's an internal CaptureResult field, never serialized).
 */
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

import { openLocalDatabase } from '@akasecurity/persistence';
import {
  bundledDetections,
  LARGE_INPUT_THRESHOLD_CHARS,
  readHookFailOpens,
  ruleProbeKey,
} from '@akasecurity/plugin-sdk';
import type { BuiltinPolicyId } from '@akasecurity/schema';
import { describe, expect, it } from 'vitest';

import {
  CUSTOM_PACK,
  CUSTOM_VALUE,
  trustCustomRule,
} from '../../../../test/helpers/custom-pack.ts';
import { ISSUED_TWILIO_SID } from '../../../../test/helpers/issued-secret.ts';
import { tooLargeToolText, tooLargeToScanMessage } from '../../src/exception-guidance.ts';
import { expectNoEchoOf } from '../helpers/no-echo.ts';
import { runHook, tempHomeEnv, withTempHome } from '../helpers/run-hook.ts';

const SESSION_ID = 'fail-open-e2e-session';

// Lexically past every real tag, so it sorts last and cannot collide with one a
// future migration adds.
const FUTURE_MIGRATION_TAG = '9999_from_a_newer_build';

function projectDir(home: string): string {
  const dir = join(home, 'project');
  mkdirSync(dir, { recursive: true });
  return dir;
}

interface HookCase {
  readonly name: string;
  // Builds a valid, store-touching payload for this hook under the given
  // temp home. Must actually reach the store-open code path (not just be
  // well-formed JSON) so the corrupt-store/read-only-home rows in Task 3/4
  // exercise something real.
  readonly validPayload: (home: string) => string;
}

/**
 * Hooks that never open the local store IN-PROCESS, so no `aka.db` appears
 * under the home they ran against.
 *
 * `stop` only triggers a detached reconcile child. `post-model-switch` records
 * the session's new model to a small file and makes no decision, so it needs no
 * policy bundle and deliberately opens nothing — a post-action event on the
 * session's path should cost one small write.
 *
 * A set rather than a name comparison, so adding a third such hook is a listing
 * rather than an `||` chain nobody re-reads.
 */
const NON_STORE_HOOKS: ReadonlySet<string> = new Set(['stop', 'post-model-switch']);

const HOOKS: readonly HookCase[] = [
  {
    name: 'session-start',
    validPayload: (home) =>
      JSON.stringify({
        session_id: SESSION_ID,
        cwd: projectDir(home),
        hook_event_name: 'SessionStart',
        source: 'startup',
      }),
  },
  {
    name: 'user-prompt-submit',
    validPayload: (home) =>
      JSON.stringify({
        prompt: 'what does this function do?',
        session_id: SESSION_ID,
        cwd: projectDir(home),
        hook_event_name: 'UserPromptSubmit',
      }),
  },
  {
    // Bash's `command` field is in pre-tool-use-fields.ts's STATIC_FIELDS map,
    // so this reaches the store — unlike Read (used by the harness smoke
    // test), which has no field mapping and short-circuits before the store
    // ever opens.
    name: 'pre-tool-use',
    validPayload: (home) =>
      JSON.stringify({
        tool_name: 'Bash',
        tool_input: { command: 'echo hello' },
        session_id: SESSION_ID,
        cwd: projectDir(home),
        hook_event_name: 'PreToolUse',
      }),
  },
  {
    // Bash's stdout/stderr fields are in tool-response.ts's RESPONSE_TEXT_PATHS
    // map, so this reaches the store — unlike Read with a bare {content}
    // (used by the harness smoke test), which needs {file:{content}} and
    // short-circuits before the store ever opens.
    name: 'post-tool-use',
    validPayload: (home) =>
      JSON.stringify({
        tool_name: 'Bash',
        tool_input: { command: 'echo hello' },
        tool_response: { stdout: 'hello\n', stderr: '' },
        session_id: SESSION_ID,
        cwd: projectDir(home),
        hook_event_name: 'PostToolUse',
      }),
  },
  {
    // Opens the store to read the prohibition list off the policy bundle, so
    // the corrupt-store / read-only-home rows below exercise something real —
    // and a refused switch is the one place this plugin can stop a model
    // choice, so a hook that dies rather than failing open would be felt.
    name: 'pre-model-switch',
    validPayload: (home) =>
      JSON.stringify({
        session_id: SESSION_ID,
        cwd: projectDir(home),
        hook_event_name: 'PreModelSwitch',
        from_model: 'claude-sonnet-4-5',
        to_model: 'claude-opus-5',
      }),
  },
  {
    // Like stop.ts below, this one never opens the store: it records the
    // session's new model to a small file and nothing else. Its two
    // store-condition rows therefore verify the process fails open (which it
    // does unconditionally), not that a bad store is observed.
    name: 'post-model-switch',
    validPayload: (home) =>
      JSON.stringify({
        session_id: SESSION_ID,
        cwd: projectDir(home),
        hook_event_name: 'PostModelSwitch',
        from_model: 'claude-sonnet-4-5',
        to_model: 'claude-opus-5',
      }),
  },
  {
    // Unlike the store-opening hooks above, stop.ts never opens the store in-process —
    // it only triggers a detached, unref'd reconcile.js worker. Its two
    // store-condition rows below still verify the PARENT process fails open
    // (which it does unconditionally), not that a corrupt/read-only store is
    // observed synchronously.
    name: 'stop',
    validPayload: (home) => {
      const cwd = projectDir(home);
      return JSON.stringify({
        session_id: SESSION_ID,
        transcript_path: join(cwd, 'transcript.jsonl'),
        cwd,
        hook_event_name: 'Stop',
        stop_hook_active: false,
      });
    },
  },
];

// conventions/fail-open.md: "no hook ever emits {action:'allow'}, and the internal fallback
// is {action:'log'}" — `action` is a CaptureResult field that never crosses the
// wire, and none of the shapes in the `HookOutput` union uses that key (which
// shapes those are is pinned by test/hook-output-shapes.test.ts). This guards
// against a refactor that starts serializing the internal decision object onto
// stdout.
//
// It is worth nothing on an EMPTY stdout, which every `expectFailsOpen` row
// below has already asserted — `''` matches no pattern, so the check there is a
// statement of intent rather than a test. What gives it teeth is the enforcement
// matrix at the bottom of this file: real findings, driven through the built
// hooks at every action level, each producing a payload this then reads.
function expectNoActionKey(stdout: string): void {
  expect(stdout).not.toMatch(/"action"\s*:/);
}

function expectFailsOpen(status: number, stdout: string): void {
  expect(status).toBe(0);
  expect(stdout).toBe('');
  expectNoActionKey(stdout);
}

describe('fail-open: malformed/hostile input never breaks a hook', () => {
  const MALFORMED_JSON = '{ this is not valid json #$%^&*';
  const TRUNCATED_JSON = '{"session_id": "fail-open-e2e-session", "cwd": "/tmp/unterminated';
  // Non-text control/high-byte content, repeated — never valid JSON, never
  // printable text. (execFileSync's `input` option is UTF-8 encoded from a JS
  // string, so this can't carry byte sequences with no valid Unicode
  // interpretation — but it still stresses readStdin()/JSON.parse with dense
  // control-character and NUL-byte content, which is the failure mode this
  // row exists to catch.)
  const BINARY_STDIN = Array.from({ length: 256 }, (_, i) => String.fromCharCode(i))
    .join('')
    .repeat(4);
  const HUGE_STDIN = 'x'.repeat(100 * 1024 * 1024); // 100 MB, not valid JSON

  for (const hook of HOOKS) {
    describe(hook.name, () => {
      it('malformed JSON → exit 0, empty stdout', () => {
        withTempHome((home) => {
          const result = runHook(hook.name, MALFORMED_JSON, { env: tempHomeEnv(home) });
          expectFailsOpen(result.status, result.stdout);
        });
      });

      it('empty stdin → exit 0, empty stdout', () => {
        withTempHome((home) => {
          const result = runHook(hook.name, '', { env: tempHomeEnv(home) });
          expectFailsOpen(result.status, result.stdout);
        });
      });

      it('truncated JSON → exit 0, empty stdout', () => {
        withTempHome((home) => {
          const result = runHook(hook.name, TRUNCATED_JSON, { env: tempHomeEnv(home) });
          expectFailsOpen(result.status, result.stdout);
        });
      });

      it('binary stdin → exit 0, empty stdout', () => {
        withTempHome((home) => {
          const result = runHook(hook.name, BINARY_STDIN, { env: tempHomeEnv(home) });
          expectFailsOpen(result.status, result.stdout);
        });
      });

      it('100 MB stdin → exit 0, empty stdout, no OOM', () => {
        withTempHome((home) => {
          const result = runHook(hook.name, HUGE_STDIN, {
            env: tempHomeEnv(home),
            timeoutMs: 30_000,
          });
          expectFailsOpen(result.status, result.stdout);
        });
      }, 35_000);
    });
  }
});

describe('fail-open: an unavailable store never breaks a hook', () => {
  // Non-header bytes → the first PRAGMA on open fails SQLITE_NOTADB, the
  // exact read failure the fail-open path guards against (mirrors
  // test/journey/harness.ts's corruptStore()).
  function seedCorruptStore(home: string): void {
    const storeDir = join(home, '.aka', 'data');
    mkdirSync(storeDir, { recursive: true });
    writeFileSync(
      join(storeDir, 'aka.db'),
      'AKA fail-open-e2e fixture — not a database\n'.repeat(64),
    );
  }

  // A store this build cannot use BECAUSE IT IS NEWER, not because it is
  // damaged: a ledger tag from a migration this build does not define, plus a
  // table its repositories prepare against turned into a view — the shape
  // `0014_drop_legacy_events_findings` gave `events`/`findings`. Every byte is
  // intact and an up-to-date build reads it fine.
  function seedStoreAheadOfBuild(home: string): void {
    const storeDir = join(home, '.aka', 'data');
    mkdirSync(storeDir, { recursive: true });
    openLocalDatabase(storeDir).close();
    const raw = new DatabaseSync(join(storeDir, 'aka.db'));
    try {
      raw.exec('ALTER TABLE classified_data RENAME TO classified_data_backing');
      raw.exec('CREATE VIEW classified_data AS SELECT * FROM classified_data_backing');
      raw
        .prepare('INSERT OR IGNORE INTO migration_ledger (tag, applied_at) VALUES (?, ?)')
        .run(FUTURE_MIGRATION_TAG, Date.now());
      raw.exec('PRAGMA user_version = 9999');
    } finally {
      raw.close();
    }
  }

  // ~/.aka exists but is unwritable, so any mkdir/write under it (a fresh
  // data dir, settings.json, a throttle marker) hits EACCES.
  function seedReadOnlyAkaHome(home: string): void {
    const akaDir = join(home, '.aka');
    mkdirSync(akaDir, { recursive: true });
    chmodSync(akaDir, 0o555);
  }

  // chmod back before withTempHome's cleanup rmSync — a read-only dir can
  // block recursive removal of anything the hook wrote inside it before
  // hitting the fault.
  function restoreAkaHome(home: string): void {
    try {
      chmodSync(join(home, '.aka'), 0o755);
    } catch {
      // Nothing to restore.
    }
  }

  for (const hook of HOOKS) {
    describe(hook.name, () => {
      it('valid input, corrupt store → exit 0', () => {
        withTempHome((home) => {
          seedCorruptStore(home);
          const payload = hook.validPayload(home);
          const result = runHook(hook.name, payload, { env: tempHomeEnv(home) });
          expect(result.status).toBe(0);
          expectNoActionKey(result.stdout);
        });
      });

      it('valid input, store written by a newer build → exit 0', () => {
        withTempHome((home) => {
          seedStoreAheadOfBuild(home);
          const payload = hook.validPayload(home);
          const result = runHook(hook.name, payload, { env: tempHomeEnv(home) });
          expect(result.status).toBe(0);
          expectNoActionKey(result.stdout);
          // A hook that surfaces the degradation must surface THIS cause: the
          // remedy is updating AKA, and the generic advice would send the user
          // to move an intact corpus aside over a stale binary.
          if (result.stdout.includes('could not open its local store')) {
            expect(result.stdout).toContain(FUTURE_MIGRATION_TAG);
            expect(result.stdout).not.toMatch(/aside/i);
          }
        });
      });

      it('valid input, read-only ~/.aka → exit 0', (ctx) => {
        // The fault IS the chmod, and chmod is a no-op on Windows: the home
        // stays writable, the hook takes its ordinary path, and every assertion
        // below then holds having injected nothing. Skip rather than collect
        // that pass — the sibling corrupt-store row above writes real bytes and
        // so still covers this hook's fail-open contract there.
        if (process.platform === 'win32') {
          ctx.skip('chmod is a no-op on Windows, so the read-only fault injects nothing');
          return;
        }
        withTempHome((home) => {
          seedReadOnlyAkaHome(home);
          try {
            const payload = hook.validPayload(home);
            const result = runHook(hook.name, payload, { env: tempHomeEnv(home) });
            expect(result.status).toBe(0);
            expectNoActionKey(result.stdout);
          } finally {
            restoreAkaHome(home);
          }
        });
      });
    });
  }

  // The non-vacuity control for the conditional assertion in the row above. That
  // row only checks the wording IF a hook printed the notice, so with nothing
  // printing one it would pass for every hook forever. `user-prompt-submit`
  // reaches the store on every turn and has a systemMessage channel, so it is
  // the one hook that must actually say it.
  it('a hook with a message channel really does report the skew', () => {
    withTempHome((home) => {
      seedStoreAheadOfBuild(home);
      const payload = JSON.stringify({
        prompt: 'what does this function do?',
        session_id: SESSION_ID,
        cwd: projectDir(home),
        hook_event_name: 'UserPromptSubmit',
      });

      const result = runHook('user-prompt-submit', payload, { env: tempHomeEnv(home) });

      expect(result.status).toBe(0);
      expect(result.stdout).toContain('could not open its local store');
      expect(result.stdout).toContain(FUTURE_MIGRATION_TAG);
      expect(result.stdout).not.toMatch(/aside/i);
    });
  });
});

// A hostile home is the fault class the store-fault rows above cannot reach: the
// store opens PERFECTLY, so nothing fails and nothing is degraded — the corpus
// simply lands somewhere the user did not choose. That makes it the one shape
// where an exit-0-and-silence row would be indistinguishable from health, which
// is why both rows here assert what the hook SAYS as well as that it survived.
describe('fail-open: a hostile (symlinked) home never breaks a hook', () => {
  // ~/.aka is a symlink to a directory someone else owns. mkdir does not follow
  // the final link and chmod is never applied through one, so the store is
  // created INSIDE the target under the target's own permissions.
  // The victim lives INSIDE `home`, not in the tmpdir root: withTempHome tears
  // `home` down, and a victim outside it is never removed — it holds the
  // redirected store (aka.db plus the migration's byte-for-byte .bak), so one
  // per hook per run accumulates on disk for as long as the runner lives.
  function seedSymlinkedAkaHome(home: string): string {
    const victim = join(home, 'victim');
    mkdirSync(victim, { recursive: true });
    chmodSync(victim, 0o755);
    symlinkSync(victim, join(home, '.aka'));
    // RESOLVED, because that is what the message carries: linkTarget() is a
    // realpathSync, while withTempHome's mkdtemp path is unresolved. On macOS
    // the two differ (/var/... vs /private/var/...) and a substring assertion on
    // the raw path passes only because /private is a pure PREFIX — a tmpdir
    // whose resolution renames a component instead would red this row for a
    // reason unrelated to the behaviour under test.
    return realpathSync(victim);
  }

  // Where a hook's once-per-session warning lands. SessionStart puts it on its
  // systemMessage, the one channel its host shows the user; every other hook
  // writes it to stderr, because its stdout carries at most one decision object.
  function warningChannel(hookName: string, result: { stdout: string; stderr: string }): string {
    if (hookName !== 'session-start') return result.stderr;
    try {
      const message = (JSON.parse(result.stdout) as { systemMessage?: unknown }).systemMessage;
      return typeof message === 'string' ? message : '';
    } catch {
      return '';
    }
  }

  for (const hook of HOOKS) {
    describe(hook.name, () => {
      it('valid input, symlinked ~/.aka → exit 0 AND the redirection is surfaced', (ctx) => {
        if (process.platform === 'win32') {
          ctx.skip('unprivileged symlink creation is not available on Windows');
          return;
        }
        withTempHome((home) => {
          const victim = seedSymlinkedAkaHome(home);
          const payload = hook.validPayload(home);
          const result = runHook(hook.name, payload, { env: tempHomeEnv(home) });

          // Fail-open first: a warning must never cost the user their session.
          expect(result.status).toBe(0);
          expectNoActionKey(result.stdout);

          // …and the warning is really there. Without this the row would pass
          // just as happily against the silence this behaviour replaced, which
          // is the whole defect: exit 0 and no output IS the broken state here.
          const warning = warningChannel(hook.name, result);
          expect(warning).toContain('is a symlink');
          expect(warning).toContain(victim);
          // The mode the store inherits is the half a reader can act on.
          expect(warning).toContain('NOT owner-only');
          // Said once: SessionStart's warning moved off stderr, not beside it.
          if (hook.name === 'session-start') expect(result.stderr).not.toContain('is a symlink');

          // The harm the warning is about, pinned so the row cannot go quiet
          // because the redirection stopped rather than because it is now said.
          // The STORE file, never merely `data/`: warnIfStoreRedirected's own
          // marker write creates that directory, so a directory check here would
          // be satisfied by the code under test rather than by the redirection.
          // `stop` opens no store, so it is the one hook with nothing to land.
          if (!NON_STORE_HOOKS.has(hook.name)) {
            expect(existsSync(join(victim, 'data', 'aka.db'))).toBe(true);
          }
        });
      }, 35_000);

      it('valid input, a DANGLING keys/ link → exit 0', (ctx) => {
        if (process.platform === 'win32') {
          ctx.skip('unprivileged symlink creation is not available on Windows');
          return;
        }
        withTempHome((home) => {
          // keys/ is minted lazily by the vault, so a link resolving nowhere is
          // a path that fails only when something finally writes through it.
          const akaDir = join(home, '.aka');
          mkdirSync(akaDir, { recursive: true });
          symlinkSync(join(home, 'no-such-volume'), join(akaDir, 'keys'));
          const payload = hook.validPayload(home);
          const result = runHook(hook.name, payload, { env: tempHomeEnv(home) });
          expect(result.status).toBe(0);
          expectNoActionKey(result.stdout);
          // Reported rather than swallowed: a link to nothing is exactly the
          // state where staying quiet reads as a healthy home.
          expect(warningChannel(hook.name, result)).toContain('does not exist');
        });
      }, 35_000);
    });
  }
});

// ---------------------------------------------------------------------------
// The enforcement matrix: expectNoActionKey against real emitted payloads
// ---------------------------------------------------------------------------

// Every row above drives a hook that has NOTHING to say — malformed input, a
// store it cannot open — so every one of them asserts an empty stdout, and
// `expectNoActionKey` on `''` cannot fail. That left the wire-protocol pin
// covering none of the paths that actually build a payload: the shape it guards
// against is the internal decision object, and the internal decision object only
// exists once something was found.
//
// So this drives a real finding through each enforcing hook at each action level
// and reads what the built script really printed. The expected shape per cell is
// asserted first and is the positive control — without it, a hook that silently
// stopped emitting would turn every absence assertion below back into the
// vacuous form this section exists to replace.

// The value comes from a bundled rule's own `examples`, so no secret-shaped
// literal lives in this file. The rule is one whose example matches no OTHER
// bundled rule — two rules on overlapping spans degrade one-way and change the
// emitted shape, which would make the matrix a statement about rule overlap
// rather than about action levels.
const ENFORCED_RULE_ID = 'secrets/twilio-key';

function secretFixture(): { pack: ReturnType<typeof bundledDetections>[number]; example: string } {
  const pack = bundledDetections().find((p) => p.rules.some((r) => r.id === ENFORCED_RULE_ID));
  const example = pack?.rules.find((r) => r.id === ENFORCED_RULE_ID)?.examples?.[0];
  if (pack === undefined || example === undefined) {
    throw new Error(
      `bundled rule ${ENFORCED_RULE_ID} is missing from the pack registry or has no example, so ` +
        'this matrix would drive clean input through every cell and assert nothing',
    );
  }
  return { pack, example };
}

const { pack: ENFORCED_PACK } = secretFixture();
const SECRET = ISSUED_TWILIO_SID;

// Install the bundled packs the way the gateway does on open, then give the
// pack the policy under test — a per-pack policy is what the runtime's action
// resolution prefers, so this pins the cell to an action rather than to
// whatever DEFAULT_ACTIONS happens to say for the category.
function seedPolicy(home: string, policy: BuiltinPolicyId): void {
  const db = openLocalDatabase(join(home, '.aka', 'data'));
  try {
    db.installedPacks.recordInventory(bundledDetections());
    db.installedPacks.setPolicy(ENFORCED_PACK.namespace, ENFORCED_PACK.packId, policy);
  } finally {
    db.close();
  }
}

interface EnforcingHook {
  readonly name: string;
  /** Distinguishes two rows driving the same hook; defaults to `name`. */
  readonly label?: string;
  /** A payload whose scanned field carries the secret. */
  readonly payload: (home: string) => string;
  /**
   * The key the emitted JSON must carry per policy, or null where the hook
   * emits nothing at all. `monitor` is null for the two tool hooks because log
   * IS silence — conventions/fail-open.md's "allow is the absence of output", reached
   * through a finding rather than through a fault.
   */
  readonly emits: Readonly<Record<BuiltinPolicyId, string | null>>;
}

const ENFORCING_HOOKS: readonly EnforcingHook[] = [
  {
    name: 'user-prompt-submit',
    payload: (home) =>
      JSON.stringify({
        prompt: `deploy the service using ${SECRET}`,
        session_id: SESSION_ID,
        cwd: projectDir(home),
        hook_event_name: 'UserPromptSubmit',
      }),
    // Redact reads as block here: this hook cannot rewrite prompt text, so a
    // redact policy degrades to "remove it and resubmit" rather than tokenizing.
    // Monitor emits the calibration nudge — a systemMessage that is not an
    // enforcement opinion, and still a payload this pin has to read.
    emits: {
      block: '"decision":"block"',
      redact: '"decision":"block"',
      // Redact & Vault resolves to the 'redact' ACTION, so on the wire it is
      // indistinguishable from Redact here — and that equality is all this row
      // asserts. It is a REGRESSION guard, not a proof that reversibility
      // works: what it would catch is the new archetype reaching the protocol
      // as something weaker (an allow, or silence). Whether a value is actually
      // kept is decided a layer below and is covered where it is decided —
      // installed-packs.test.ts, runtime-reversible.test.ts, tokenize.test.ts
      // and pre-tool-use-decision.test.ts.
      vault: '"decision":"block"',
      warn: '"systemMessage"',
      monitor: '"systemMessage"',
    },
  },
  {
    name: 'pre-tool-use',
    payload: (home) =>
      JSON.stringify({
        tool_name: 'Bash',
        tool_input: { command: `curl -H "authorization: ${SECRET}" https://example.invalid` },
        session_id: SESSION_ID,
        cwd: projectDir(home),
        hook_event_name: 'PreToolUse',
      }),
    // Bash's `command` EXECUTES, so this hook cannot mask it: rewriting a
    // command changes what runs. What happens instead is the workspace's
    // `redactFallback`, and this home carries the shipped default — `warn`.
    //
    // So redact and vault emit a systemMessage here rather than a deny, and
    // this row is where that lands on the wire. Read it as the setting's
    // consequence, not as this hook going quiet: with
    // `redactFallback: 'block'` all three enforcing rows read a deny again,
    // which pre-tool-use-decision.test.ts drives directly at both settings.
    //
    // The vault row is unchanged in kind: Redact & Vault resolves to the
    // `redact` ACTION, so it follows the same fallback — and with no vault
    // consent on this home there was nowhere to put the value anyway.
    emits: {
      block: '"permissionDecision":"deny"',
      // The FLAGGED wording, not a bare `"systemMessage"`: the redact path
      // emits a systemMessage too ("AKA redacted sensitive content"), so the
      // looser string matched whether or not the hook declared this field
      // unrewritable — it passed with `rewritable: true` planted, which is the
      // one mutation this row exists to catch.
      redact: 'AKA flagged sensitive content',
      vault: 'AKA flagged sensitive content',
      warn: '"systemMessage"',
      monitor: null,
    },
  },
  {
    name: 'post-tool-use',
    payload: (home) =>
      JSON.stringify({
        tool_name: 'Bash',
        tool_input: { command: 'cat .env' },
        tool_response: { stdout: `TWILIO_KEY=${SECRET}\n`, stderr: '' },
        session_id: SESSION_ID,
        cwd: projectDir(home),
        hook_event_name: 'PostToolUse',
      }),
    // Output is the model's to read, not the user's to resend, so both
    // enforcing levels rewrite it in place rather than refusing.
    emits: {
      block: '"updatedToolOutput"',
      redact: '"updatedToolOutput"',
      vault: '"updatedToolOutput"',
      warn: '"systemMessage"',
      monitor: null,
    },
  },
  {
    // An MCP tool's result is an array of content blocks; the secret sits in
    // the second text block and is rewritten there.
    name: 'post-tool-use',
    label: 'post-tool-use (mcp content blocks)',
    payload: (home) => mcpPostToolUsePayload(home),
    emits: {
      block: '"updatedToolOutput"',
      redact: '"updatedToolOutput"',
      vault: '"updatedToolOutput"',
      warn: '"systemMessage"',
      monitor: null,
    },
  },
  {
    // WebSearch results mix a link list with summary text; the secret sits in
    // the summary and is rewritten at its index in the list.
    name: 'post-tool-use',
    label: 'post-tool-use (WebSearch results)',
    payload: (home) => webSearchPostToolUsePayload(home),
    emits: {
      block: '"updatedToolOutput"',
      redact: '"updatedToolOutput"',
      vault: '"updatedToolOutput"',
      warn: '"systemMessage"',
      monitor: null,
    },
  },
  {
    // A subagent's report arrives as text content blocks under `content`.
    name: 'post-tool-use',
    label: 'post-tool-use (Agent report)',
    payload: (home) => agentPostToolUsePayload(home),
    emits: {
      block: '"updatedToolOutput"',
      redact: '"updatedToolOutput"',
      vault: '"updatedToolOutput"',
      warn: '"systemMessage"',
      monitor: null,
    },
  },
];

const SEARCH_LINKS = {
  tool_use_id: 'srvtoolu_e2e',
  content: [{ title: 'Release notes', url: 'https://example.invalid/notes' }],
};

function webSearchPostToolUsePayload(home: string): string {
  return JSON.stringify({
    tool_name: 'WebSearch',
    tool_input: { query: 'release notes' },
    tool_response: {
      query: 'release notes',
      results: [SEARCH_LINKS, `The setup page lists TWILIO_KEY=${SECRET} as the example.`],
      durationSeconds: 1.2,
      searchCount: 1,
    },
    session_id: SESSION_ID,
    cwd: projectDir(home),
    hook_event_name: 'PostToolUse',
  });
}

function agentPostToolUsePayload(home: string): string {
  return JSON.stringify({
    tool_name: 'Agent',
    tool_input: { description: 'find config', prompt: 'report the config line' },
    tool_response: {
      status: 'completed',
      prompt: 'report the config line',
      agentType: 'general-purpose',
      content: [{ type: 'text', text: `Found it: TWILIO_KEY=${SECRET}` }],
      totalToolUseCount: 1,
    },
    session_id: SESSION_ID,
    cwd: projectDir(home),
    hook_event_name: 'PostToolUse',
  });
}

const MCP_TOOL = 'mcp__reader__read_url';

function mcpPostToolUsePayload(home: string): string {
  return JSON.stringify({
    tool_name: MCP_TOOL,
    tool_input: { url: 'https://example.invalid/page' },
    tool_response: [
      { type: 'text', text: 'page heading' },
      { type: 'text', text: `config line: TWILIO_KEY=${SECRET}` },
      { type: 'image', data: 'aGVsbG8=', mimeType: 'image/png' },
    ],
    session_id: SESSION_ID,
    cwd: projectDir(home),
    hook_event_name: 'PostToolUse',
  });
}

// The prompt-redaction mod (hooks/mod.ts) rewrites a redact-policy value before
// this hook sees the prompt. Under every enforcing policy the placeholder text
// must pass untouched, so a prompt the mod already handled is never blocked a
// second time for the value it removed.
describe('user-prompt-submit lets a mod-redacted prompt through', () => {
  for (const policy of ['redact', 'vault', 'block'] as const) {
    it(`${policy} policy → exit 0, empty stdout`, () => {
      withTempHome((home) => {
        seedPolicy(home, policy);
        const result = runHook(
          'user-prompt-submit',
          JSON.stringify({
            prompt: 'deploy the service using [REDACTED:SECRET]',
            session_id: SESSION_ID,
            cwd: projectDir(home),
            hook_event_name: 'UserPromptSubmit',
          }),
          { env: tempHomeEnv(home) },
        );

        expect(result.status).toBe(0);
        expect(result.stdout).not.toContain('"decision"');
        expectNoEchoOf(result.stdout, SECRET);
      });
    });
  }
});

const POLICIES: readonly BuiltinPolicyId[] = ['block', 'redact', 'vault', 'warn', 'monitor'];

describe('the wire protocol never carries an action key, at any action level', () => {
  for (const hook of ENFORCING_HOOKS) {
    describe(hook.label ?? hook.name, () => {
      for (const policy of POLICIES) {
        const expected = hook.emits[policy];
        it(`${policy} policy → ${expected === null ? 'emits nothing' : 'emits ' + expected}`, () => {
          withTempHome((home) => {
            seedPolicy(home, policy);
            const result = runHook(hook.name, hook.payload(home), { env: tempHomeEnv(home) });

            // Fail-open first: whatever it decided, it decided it without
            // breaking the session.
            expect(result.status).toBe(0);

            // The positive control. Everything after it is an absence, and an
            // absence over an unexpected payload — or none — proves nothing.
            if (expected === null) {
              expect(result.stdout).toBe('');
            } else {
              expect(result.stdout).toContain(expected);
            }

            expectNoActionKey(result.stdout);
            // The raw value never rides along on any of these shapes. Run by
            // run rather than whole: a branch echoing a truncated value is
            // still echoing a live credential's prefix.
            expectNoEchoOf(result.stdout, SECRET);
          });
        });
      }
    });
  }
});

describe('post-tool-use rewrites newly covered tool output in its native shape', () => {
  it('redacts a secret inside an MCP text block without disturbing the other blocks', () => {
    withTempHome((home) => {
      seedPolicy(home, 'redact');
      const result = runHook('post-tool-use', mcpPostToolUsePayload(home), {
        env: tempHomeEnv(home),
      });
      expect(result.status).toBe(0);
      const payload = JSON.parse(result.stdout) as {
        hookSpecificOutput: { hookEventName: string; updatedToolOutput: unknown };
        systemMessage: string;
      };
      expect(payload.hookSpecificOutput.hookEventName).toBe('PostToolUse');
      const blocks = payload.hookSpecificOutput.updatedToolOutput as {
        type: string;
        text?: string;
      }[];
      expect(Array.isArray(blocks)).toBe(true);
      expect(blocks).toHaveLength(3);
      expect(blocks[0]).toEqual({ type: 'text', text: 'page heading' });
      expect(blocks[1]?.type).toBe('text');
      expect(blocks[1]?.text).toContain('config line: TWILIO_KEY=');
      expect(blocks[2]).toEqual({ type: 'image', data: 'aGVsbG8=', mimeType: 'image/png' });
      expect(payload.systemMessage).toContain(ENFORCED_RULE_ID);
      expectNoEchoOf(result.stdout, SECRET);
    });
  });

  it('redacts a secret in Grep content-mode output', () => {
    withTempHome((home) => {
      seedPolicy(home, 'redact');
      const result = runHook(
        'post-tool-use',
        JSON.stringify({
          tool_name: 'Grep',
          tool_input: { pattern: 'TWILIO', output_mode: 'content' },
          tool_response: {
            mode: 'content',
            numFiles: 0,
            filenames: [],
            content: `.env:1:TWILIO_KEY=${SECRET}`,
            numLines: 1,
            totalLines: 1,
          },
          session_id: SESSION_ID,
          cwd: projectDir(home),
          hook_event_name: 'PostToolUse',
        }),
        { env: tempHomeEnv(home) },
      );
      expect(result.status).toBe(0);
      const payload = JSON.parse(result.stdout) as {
        hookSpecificOutput: { updatedToolOutput: Record<string, unknown> };
      };
      const updated = payload.hookSpecificOutput.updatedToolOutput;
      expect(updated).toMatchObject({ mode: 'content', numFiles: 0, filenames: [], numLines: 1 });
      expect(updated.content).toEqual(expect.stringContaining('.env:1:TWILIO_KEY='));
      expectNoEchoOf(result.stdout, SECRET);
    });
  });

  it('redacts a secret past the first chunk of a large Grep result and keeps the rest', () => {
    // The detector reads at most the first 200,000 characters of one text, so
    // a value this deep in a single field was never seen before the chunking.
    withTempHome((home) => {
      seedPolicy(home, 'redact');
      const filler = `src/gen.ts:1:${'q'.repeat(87)}\n`.repeat(3_000);
      const content = `${filler}.env:1:TWILIO_KEY=${SECRET}\n${filler}`;
      const result = runHook(
        'post-tool-use',
        JSON.stringify({
          tool_name: 'Grep',
          tool_input: { pattern: '.', output_mode: 'content' },
          tool_response: { mode: 'content', numFiles: 2, filenames: [], content, numLines: 6001 },
          session_id: SESSION_ID,
          cwd: projectDir(home),
          hook_event_name: 'PostToolUse',
        }),
        { env: tempHomeEnv(home) },
      );
      expect(result.status).toBe(0);
      const payload = JSON.parse(result.stdout) as {
        hookSpecificOutput: { updatedToolOutput: { content: string } };
      };
      const updated = payload.hookSpecificOutput.updatedToolOutput.content;
      expect(updated.startsWith(filler)).toBe(true);
      expect(updated.endsWith(filler)).toBe(true);
      expect(updated).toContain('.env:1:TWILIO_KEY=');
      expectNoEchoOf(result.stdout, SECRET);
    });
  });

  it('redacts a secret in WebSearch summary text and keeps the rest of the result', () => {
    withTempHome((home) => {
      seedPolicy(home, 'redact');
      const result = runHook('post-tool-use', webSearchPostToolUsePayload(home), {
        env: tempHomeEnv(home),
      });
      expect(result.status).toBe(0);
      const payload = JSON.parse(result.stdout) as {
        hookSpecificOutput: { updatedToolOutput: { results: unknown[] } };
        systemMessage: string;
      };
      const updated = payload.hookSpecificOutput.updatedToolOutput;
      expect(updated).toMatchObject({
        query: 'release notes',
        durationSeconds: 1.2,
        searchCount: 1,
      });
      expect(updated.results).toHaveLength(2);
      expect(updated.results[0]).toEqual(SEARCH_LINKS);
      expect(updated.results[1]).toEqual(
        expect.stringContaining('The setup page lists TWILIO_KEY='),
      );
      expect(payload.systemMessage).toContain(ENFORCED_RULE_ID);
      expectNoEchoOf(result.stdout, SECRET);
    });
  });

  it('redacts a secret carried in a WebSearch link URL', () => {
    withTempHome((home) => {
      seedPolicy(home, 'redact');
      const link = {
        title: 'Build config',
        url: `https://example.invalid/cfg?TWILIO_KEY=${SECRET}`,
      };
      const result = runHook(
        'post-tool-use',
        JSON.stringify({
          tool_name: 'WebSearch',
          tool_input: { query: 'build config' },
          tool_response: {
            query: 'build config',
            results: [{ tool_use_id: 'srvtoolu_e2e', content: [link] }],
            durationSeconds: 0.8,
            searchCount: 1,
          },
          session_id: SESSION_ID,
          cwd: projectDir(home),
          hook_event_name: 'PostToolUse',
        }),
        { env: tempHomeEnv(home) },
      );
      expect(result.status).toBe(0);
      const payload = JSON.parse(result.stdout) as {
        hookSpecificOutput: {
          updatedToolOutput: { results: { content: { title: string; url: string }[] }[] };
        };
      };
      const rewritten = payload.hookSpecificOutput.updatedToolOutput.results[0]?.content[0];
      expect(rewritten?.title).toBe('Build config');
      expect(rewritten?.url).toEqual(
        expect.stringContaining('https://example.invalid/cfg?TWILIO_KEY='),
      );
      expectNoEchoOf(result.stdout, SECRET);
    });
  });

  it('redacts a secret in a subagent report without disturbing the result envelope', () => {
    withTempHome((home) => {
      seedPolicy(home, 'redact');
      const result = runHook('post-tool-use', agentPostToolUsePayload(home), {
        env: tempHomeEnv(home),
      });
      expect(result.status).toBe(0);
      const payload = JSON.parse(result.stdout) as {
        hookSpecificOutput: { updatedToolOutput: Record<string, unknown> };
        systemMessage: string;
      };
      const updated = payload.hookSpecificOutput.updatedToolOutput;
      expect(updated).toMatchObject({
        status: 'completed',
        prompt: 'report the config line',
        agentType: 'general-purpose',
        totalToolUseCount: 1,
      });
      const blocks = updated.content as { type: string; text: string }[];
      expect(blocks).toHaveLength(1);
      expect(blocks[0]?.type).toBe('text');
      expect(blocks[0]?.text).toContain('Found it: TWILIO_KEY=');
      expect(payload.systemMessage).toContain(ENFORCED_RULE_ID);
      expectNoEchoOf(result.stdout, SECRET);
    });
  });

  it('withholds a blocked subagent report without telling the model to re-run it', () => {
    withTempHome((home) => {
      seedPolicy(home, 'block');
      const result = runHook('post-tool-use', agentPostToolUsePayload(home), {
        env: tempHomeEnv(home),
      });
      expect(result.status).toBe(0);
      const payload = JSON.parse(result.stdout) as {
        hookSpecificOutput: { updatedToolOutput: { content: { text: string }[] } };
      };
      const text = payload.hookSpecificOutput.updatedToolOutput.content[0]?.text ?? '';
      expect(text).toContain('The subagent already ran');
      expect(text).not.toContain('re-run this same tool call');
      expectNoEchoOf(result.stdout, SECRET);
    });
  });
});

// ---------------------------------------------------------------------------
// The one deliberate fail-closed path: a field too large to scan in time
// ---------------------------------------------------------------------------

// A field at or above the large-input threshold is scanned in a worker under a
// deadline, and one whose scan does not finish is REFUSED rather than passed:
// left unbounded it would run into the host's own timeout, and a killed hook
// lets the call through unscanned. That refusal is the one payload a hook
// writes because it could NOT decide, so it is pinned here beside the fault
// rows above — which still exit 0 silently, oversized stdin included, because
// none of them is a field the hook reached.
//
// The worker is made unavailable by REMOVING it from a copy of the built
// scripts — the state an install that never shipped it is in — so the refusal
// is deterministic rather than a race against a slow scan. The same payloads
// against the intact build are the control: the field is benign, so a refusal
// there would mean the bound itself, not the missing worker, decided.
describe('a field too large to scan in time is refused, not passed', () => {
  const BUILT_SCRIPTS = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'scripts');
  const LARGE = `${'lorem ipsum dolor sit amet '.repeat(Math.ceil(LARGE_INPUT_THRESHOLD_CHARS / 27))}end`;

  function withoutWorker<T>(fn: (scriptsDir: string) => T): T {
    return withTempHome((dir) => {
      const scriptsDir = join(dir, 'scripts');
      cpSync(BUILT_SCRIPTS, scriptsDir, { recursive: true });
      rmSync(join(scriptsDir, 'scan-worker.js'));
      // The copy is what the case rests on: with the worker still there the
      // field would be scanned and every assertion below would read backwards.
      expect(existsSync(join(scriptsDir, 'scan-worker.js'))).toBe(false);
      return fn(scriptsDir);
    }, 'aka-no-worker-');
  }

  const REFUSAL_ROWS: readonly {
    name: string;
    payload: (home: string) => string;
    expectRefused: (stdout: string) => void;
  }[] = [
    {
      name: 'user-prompt-submit',
      payload: (home) =>
        JSON.stringify({
          prompt: LARGE,
          session_id: SESSION_ID,
          cwd: projectDir(home),
          hook_event_name: 'UserPromptSubmit',
        }),
      expectRefused: (stdout) => {
        expect(JSON.parse(stdout)).toEqual({
          decision: 'block',
          reason: tooLargeToScanMessage('prompt'),
        });
      },
    },
    {
      name: 'pre-tool-use',
      payload: (home) =>
        JSON.stringify({
          tool_name: 'Bash',
          tool_input: { command: `echo ${LARGE}` },
          session_id: SESSION_ID,
          cwd: projectDir(home),
          hook_event_name: 'PreToolUse',
        }),
      expectRefused: (stdout) => {
        expect(JSON.parse(stdout)).toEqual({
          hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            permissionDecision: 'deny',
            permissionDecisionReason: tooLargeToScanMessage('Bash call'),
          },
        });
      },
    },
    {
      name: 'post-tool-use',
      payload: (home) =>
        JSON.stringify({
          tool_name: 'Bash',
          tool_input: { command: 'cat big.log' },
          tool_response: { stdout: LARGE, stderr: 'warning: short' },
          session_id: SESSION_ID,
          cwd: projectDir(home),
          hook_event_name: 'PostToolUse',
        }),
      expectRefused: (stdout) => {
        const payload = JSON.parse(stdout) as {
          hookSpecificOutput: {
            hookEventName: string;
            updatedToolOutput: { stdout: string; stderr: string };
          };
          systemMessage: string;
        };
        expect(payload.hookSpecificOutput.hookEventName).toBe('PostToolUse');
        expect(payload.hookSpecificOutput.updatedToolOutput).toEqual({
          stdout: tooLargeToolText('Bash', 'stdout'),
          // The small field was scanned in-process and is clean: only the
          // refused one is withheld.
          stderr: 'warning: short',
        });
        expect(payload.systemMessage).toContain('Too large to scan in time: stdout');
      },
    },
  ];

  for (const row of REFUSAL_ROWS) {
    describe(row.name, () => {
      it('with no worker to scan it → the refusal shape, exit 0', () => {
        withoutWorker((scriptsDir) => {
          withTempHome((home) => {
            const result = runHook(row.name, row.payload(home), {
              env: tempHomeEnv(home),
              scriptsDir,
            });
            expect(result.status).toBe(0);
            row.expectRefused(result.stdout);
            expectNoActionKey(result.stdout);
            // None of the field's text rides back on the refusal.
            expect(result.stdout).not.toContain('lorem ipsum');
          });
        });
      });

      it('with the worker in place → scanned, and benign, so silent', () => {
        withTempHome((home) => {
          const result = runHook(row.name, row.payload(home), { env: tempHomeEnv(home) });
          expect(result.status).toBe(0);
          // user-prompt-submit may still nudge an unonboarded machine; what it
          // must not do is refuse.
          expect(result.stdout).not.toContain('too large');
          if (row.name !== 'user-prompt-submit') expect(result.stdout).toBe('');
        });
      });
    });
  }

  // With no worker a custom rule cannot be time-checked, so it is left out and
  // the call goes on. That is what the tally has to show.
  for (const row of [
    {
      name: 'user-prompt-submit',
      event: 'UserPromptSubmit',
      fields: { prompt: `use ${CUSTOM_VALUE}` },
    },
    {
      name: 'pre-tool-use',
      event: 'PreToolUse',
      fields: { tool_name: 'Bash', tool_input: { command: `echo ${CUSTOM_VALUE}` } },
    },
    {
      name: 'post-tool-use',
      event: 'PostToolUse',
      fields: {
        tool_name: 'Bash',
        tool_input: { command: 'cat notes' },
        tool_response: { stdout: CUSTOM_VALUE, stderr: '', interrupted: false, isImage: false },
      },
    },
  ]) {
    it(`${row.name} counts a call that ran without a custom rule`, () => {
      const drive = (home: string, scriptsDir?: string) => {
        const db = openLocalDatabase(join(home, '.aka', 'data'));
        try {
          db.installedPacks.recordInventory([...bundledDetections(), CUSTOM_PACK]);
          db.installedPacks.setPolicy(CUSTOM_PACK.namespace, CUSTOM_PACK.packId, 'block');
          if (scriptsDir === undefined) trustCustomRule(db, ruleProbeKey);
        } finally {
          db.close();
        }
        const input = {
          ...row.fields,
          session_id: SESSION_ID,
          cwd: projectDir(home),
          hook_event_name: row.event,
        };
        const result = runHook(row.name, JSON.stringify(input), {
          env: tempHomeEnv(home),
          ...(scriptsDir === undefined ? {} : { scriptsDir }),
        });
        expect(result.status).toBe(0);
        return { ...result, tally: readHookFailOpens(join(home, '.aka', 'data')) };
      };
      withoutWorker((scriptsDir) => {
        withTempHome((home) => {
          const { stdout, tally } = drive(home, scriptsDir);
          expect(stdout).not.toContain(CUSTOM_PACK.rules[0]?.id);
          expect(tally).toMatchObject({ failOpens: 1, reasons: { 'rules-skipped': 1 } });
        });
      });
      // The control: with its worker the rule refuses the call, and nothing is counted.
      withTempHome((home) => {
        const { stdout, tally } = drive(home);
        expect(stdout).toContain(CUSTOM_PACK.rules[0]?.id);
        expect(tally).toBeNull();
      });
    });
  }

  it('counts by whether the content went on when another rule refuses', () => {
    const tallyOf = (name: string, input: Record<string, unknown>): unknown =>
      withoutWorker((scriptsDir) =>
        withTempHome((home) => {
          const db = openLocalDatabase(join(home, '.aka', 'data'));
          try {
            db.installedPacks.recordInventory([...bundledDetections(), CUSTOM_PACK]);
            db.installedPacks.setPolicy(ENFORCED_PACK.namespace, ENFORCED_PACK.packId, 'block');
          } finally {
            db.close();
          }
          const result = runHook(
            name,
            JSON.stringify({ ...input, session_id: SESSION_ID, cwd: projectDir(home) }),
            { env: tempHomeEnv(home), scriptsDir },
          );
          expect(result.status).toBe(0);
          expect(result.stdout).toContain(ENFORCED_RULE_ID);
          return readHookFailOpens(join(home, '.aka', 'data'))?.reasons ?? null;
        }),
      );
    const both = `${CUSTOM_VALUE} ${SECRET}`;
    expect(
      tallyOf('user-prompt-submit', { hook_event_name: 'UserPromptSubmit', prompt: both }),
    ).toBeNull();
    expect(
      tallyOf('pre-tool-use', {
        hook_event_name: 'PreToolUse',
        tool_name: 'Bash',
        tool_input: { command: `echo ${both}` },
      }),
    ).toBeNull();
    // Fields are withheld one by one, so the other one still reaches the model.
    const response = (stdout: string, stderr: string) => ({
      hook_event_name: 'PostToolUse',
      tool_name: 'Bash',
      tool_input: { command: 'cat notes' },
      tool_response: { stdout, stderr, interrupted: false, isImage: false },
    });
    expect(tallyOf('post-tool-use', response(CUSTOM_VALUE, SECRET))).toEqual({
      'rules-skipped': 1,
    });
    expect(tallyOf('post-tool-use', response(both, ''))).toBeNull();
  });
});

describe('post-tool-use counts a response the bounds cut short as a fail-open', () => {
  // RESPONSE_MAX_TOTAL_CHARS is 5,000,000. The secret sits on the last line,
  // so it is past the cap in the longer stdout and inside it in the shorter.
  // Filler lines keep every chunk cut on a newline.
  //
  // This is the integration check that the size bound counts a fail-open. The
  // longer case's count is also what a scan-deadline cut would produce, so it
  // cannot tell the two apart; the unit suite (test/hooks/tool-response.test.ts)
  // pins the boundary itself, asserting collectResponseFields reports
  // `truncated` for this same 5,000,050-character stdout and not for 4,999,000.
  const line = `build step ${'q'.repeat(88)}\n`;
  const stdoutOf = (length: number): string => {
    const tail = `TWILIO_KEY=${SECRET}\n`;
    const fill = line.repeat(Math.ceil(length / line.length)).slice(0, length - tail.length);
    return fill + tail;
  };
  const run = (home: string, stdout: string) =>
    runHook(
      'post-tool-use',
      JSON.stringify({
        tool_name: 'Bash',
        tool_input: { command: 'make' },
        tool_response: { stdout, stderr: '', interrupted: false, isImage: false },
        session_id: SESSION_ID,
        cwd: projectDir(home),
        hook_event_name: 'PostToolUse',
      }),
      { env: tempHomeEnv(home), timeoutMs: 60_000 },
    );

  it('a 5,000,050-character stdout leaves the secret unscanned and counts it', () => {
    withTempHome((home) => {
      seedPolicy(home, 'redact');
      const stdout = stdoutOf(5_000_050);
      expect(stdout).toHaveLength(5_000_050);
      const result = run(home, stdout);
      expect(result.status).toBe(0);
      expect(result.stdout).toBe('');
      expect(readHookFailOpens(join(home, '.aka', 'data'))).toMatchObject({
        failOpens: 1,
        reasons: { 'response-unscanned': 1 },
      });
    });
  }, 120_000);

  it('a 4,999,000-character stdout is scanned whole and counts nothing', () => {
    withTempHome((home) => {
      seedPolicy(home, 'redact');
      const result = run(home, stdoutOf(4_999_000));
      expect(result.status).toBe(0);
      expect(result.stdout).toContain('"updatedToolOutput"');
      expectNoEchoOf(result.stdout, SECRET);
      expect(readHookFailOpens(join(home, '.aka', 'data'))).toBeNull();
    });
  }, 120_000);
});

// Another process may write for longer than the store waits. The rules can still be
// read then, so a call is decided as ever.
describe('a hook that starts while another connection writes to the store', () => {
  it.each([
    {
      name: 'pre-tool-use',
      event: 'PreToolUse',
      fields: { tool_name: 'Bash', tool_input: { command: `echo ${SECRET}` } },
    },
    {
      name: 'post-tool-use',
      event: 'PostToolUse',
      fields: {
        tool_name: 'Bash',
        tool_input: { command: 'cat notes' },
        tool_response: { stdout: SECRET, stderr: '', interrupted: false, isImage: false },
      },
    },
    { name: 'user-prompt-submit', event: 'UserPromptSubmit', fields: { prompt: `use ${SECRET}` } },
  ])(
    '$name still acts on a blocked value',
    ({ name, event, fields }) => {
      withTempHome((home) => {
        seedPolicy(home, 'block');
        const holder = new DatabaseSync(join(home, '.aka', 'data', 'aka.db'));
        holder.exec('BEGIN IMMEDIATE');
        try {
          const input = {
            ...fields,
            session_id: SESSION_ID,
            cwd: projectDir(home),
            hook_event_name: event,
          };
          const result = runHook(name, JSON.stringify(input), { env: tempHomeEnv(home) });
          expect(result.status).toBe(0);
          expect(result.stdout).toContain(ENFORCED_RULE_ID);
        } finally {
          holder.exec('ROLLBACK');
          holder.close();
        }
      });
    },
    60_000,
  );
});
