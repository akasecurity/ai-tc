// Drives ALL FOUR real built Antigravity hooks against hostile stdin.
//
// The Claude Code sibling of this file (`fail-open.e2e.test.ts` there) asserts
// the opposite bytes: on that host a faulting hook must print NOTHING, and its
// checks are absence checks. Here every one of those same faults must instead
// produce a valid JSON object: Antigravity before 1.5.25 reads a non-zero exit and
// invalid JSON as a `deny` on the tool call, and an explicit answer does not depend
// on how a version reads silence. No absence assertion anywhere could see a
// regression that merely stopped printing.
//
// So the shape of every case here is: exit 0, stdout parses, and it parses to
// the payload that hook's own "carry on unchanged" is spelled as. Silence fails
// loudly rather than passing quietly.
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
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
import { describe, expect, it, vi } from 'vitest';

import {
  CUSTOM_PACK,
  CUSTOM_VALUE,
  trustCustomRule,
} from '../../../../test/helpers/custom-pack.ts';
import { ISSUED_TWILIO_SID } from '../../../../test/helpers/issued-secret.ts';
import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { tooLargeToScanMessage } from '../../src/exception-guidance.ts';
import { withTempHome } from '../helpers/run-hook.ts';

const HERE = dirname(fileURLToPath(import.meta.url));
// test/e2e -> plugins/antigravity
const PLUGIN_ROOT = join(HERE, '..', '..');
const SCRIPTS_DIR = join(PLUGIN_ROOT, 'scripts');

/**
 * The four hooks that delegate to `runHookFailOpen`, each with the payload the
 * host must receive when the body cannot decide. `pre-invocation` is the one
 * that takes an argument (its own manifest path), so the argv is carried here
 * rather than assumed.
 */
const HOOKS = [
  { name: 'pre-tool-use', argv: [] as string[], failOpen: { decision: 'allow' } },
  { name: 'post-tool-use', argv: [] as string[], failOpen: {} },
  { name: 'stop', argv: [] as string[], failOpen: {} },
  {
    name: 'pre-invocation',
    argv: [join(PLUGIN_ROOT, 'plugin.json')],
    failOpen: {},
  },
] as const;

/**
 * Hostile stdin, one entry per way a payload can arrive broken.
 *
 * `oversized` exercises the READ direction — a payload far past the pipe buffer
 * that the hook must consume without stalling or truncating its own answer. On
 * `pre-tool-use` its command is also far past the large-input threshold, so it
 * is scanned in a worker under the hook's deadline: a run of one repeated
 * character is cheap for every bundled rule, so it finishes well inside the
 * budget and is allowed, while the refusal rows at the end of this file drive
 * the worker-less case. It is deliberately NOT a test of the write-direction
 * flush hazard: what a hook
 * emits here is `{"decision":"allow"}` or `{}`, twenty bytes at most, so no
 * amount of oversized stdin can push its stdout past the buffer. That property
 * belongs to `emit` and is driven directly in
 * `test/hooks/fail-open-wrapper.test.ts`.
 */
const FAULTS: { label: string; input: string | Buffer }[] = [
  { label: 'empty stdin', input: '' },
  { label: 'malformed JSON', input: '{not json at all' },
  { label: 'truncated JSON', input: '{"toolCall":{"name":"run_command","args":{"CommandLine":"ec' },
  { label: 'a JSON scalar rather than an object', input: '"just-a-string"' },
  { label: 'JSON null', input: 'null' },
  { label: 'binary', input: Buffer.from([0x00, 0xff, 0xfe, 0x01, 0x02, 0x7f, 0x00]) },
  {
    label: 'oversized payload past the pipe buffer',
    input: JSON.stringify({
      toolCall: { name: 'run_command', args: { CommandLine: 'echo ' + 'A'.repeat(1024 * 1024) } },
      conversationId: 'conv-oversized',
      workspacePaths: ['/tmp'],
    }),
  },
];

interface HookRun {
  stdout: string;
  stderr: string;
  status: number;
}

// spawnSync rather than execFileSync: execFileSync returns stdout ALONE and
// lets the child's stderr through to the parent, so a hook that exits 0 while
// writing a warning reads as having written nothing. On THIS host stdout is the
// decision channel and must stay exactly one JSON object, so a once-per-session
// notice has nowhere else to go — leaving stderr uncaptured would make it
// unassertable.
// `scriptsDir` is for a case that drives a modified COPY of the build (one with
// the scan worker removed); every other case runs the build output itself.
function runHook(
  hookName: string,
  argv: readonly string[],
  home: string,
  input: string | Buffer,
  scriptsDir: string = SCRIPTS_DIR,
) {
  const result = spawnSync(process.execPath, [join(scriptsDir, `${hookName}.js`), ...argv], {
    env: { HOME: home, USERPROFILE: home },
    input,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  });
  const { error, status, stdout, stderr } = result as unknown as {
    error?: Error;
    status: number | null;
    stdout: string | null;
    stderr: string | null;
  };
  if (error && stdout === null && stderr === null) {
    return { stdout: '', stderr: error.message, status: 1 } satisfies HookRun;
  }
  return { stdout: stdout ?? '', stderr: stderr ?? '', status: status ?? 1 } satisfies HookRun;
}

/**
 * Assert the three things the host requires, in the order that makes a failure
 * readable: it exited 0, it said something, and what it said is exactly one
 * JSON object. `JSON.parse` over the WHOLE stdout is what forbids a second
 * object — two concatenated objects do not parse.
 */
function soleObject(run: HookRun): unknown {
  expect(run.status).toBe(0);
  expect(run.stdout).not.toBe('');
  return JSON.parse(run.stdout) as unknown;
}

describe.each(HOOKS)(
  '$name built hook — fails open by PRINTING, on every fault',
  (hook) => {
    it.each(FAULTS)('emits its carry-on payload on $label', (fault) => {
      // Each case gets its own throwaway home so a store one hook creates
      // cannot change how the next one behaves.
      const run = withTempHome(
        (home) => runHook(hook.name, hook.argv, home, fault.input),
        `aka-agy-failopen-${hook.name}-`,
      );
      expect(soleObject(run)).toEqual(hook.failOpen);
    });

    it('emits its carry-on payload over a store that cannot be opened', () => {
      // The fault that is not about stdin: the hook's own dependency is broken.
      // Not the "SQLite format 3\0" header, so the first PRAGMA fails
      // SQLITE_NOTADB.
      //
      // Note what this does and does not reach. `openGatewayOrNull` catches the
      // open failure and returns null by design, so the body still returns a
      // normal decision — this proves the degraded path answers, NOT that the
      // wrapper's catch works. No fault available here makes a body throw after
      // the store opens, so the wrapper's throw branch is covered by
      // `test/hooks/fail-open-wrapper.test.ts` and by nothing at this tier.
      const run = withTempHome((home) => {
        const dataDir = join(home, '.aka', 'data');
        mkdirSync(dataDir, { recursive: true });
        writeFileSync(
          join(dataDir, 'aka.db'),
          'AKA corrupt-store fixture — not a database\n'.repeat(64),
        );
        return runHook(
          hook.name,
          hook.argv,
          home,
          JSON.stringify({
            toolCall: { name: 'run_command', args: { CommandLine: 'echo hello' } },
            stepIdx: 0,
            conversationId: 'conv-corrupt',
            workspacePaths: ['/tmp'],
          }),
        );
      }, `aka-agy-failopen-${hook.name}-corrupt-`);
      expect(soleObject(run)).toEqual(hook.failOpen);
    });

    // A hostile home is the fault class the corrupt-store case cannot reach: the
    // store opens PERFECTLY, so nothing is degraded — the corpus simply lands
    // somewhere the user did not choose. The hook must still print its decision,
    // as on every path here, AND say where the store went, on a channel that
    // cannot disturb it.
    it('still prints its decision on a symlinked home, and says the store moved', (ctx) => {
      if (process.platform === 'win32') {
        ctx.skip('unprivileged symlink creation is not available on Windows');
        return;
      }
      let victim = '';
      const run = withTempHome((home) => {
        // Inside `home` so withTempHome's teardown removes it, and RESOLVED
        // because linkTarget() realpaths what it reports.
        const target = join(home, 'victim');
        mkdirSync(target, { recursive: true });
        chmodSync(target, 0o755);
        symlinkSync(target, join(home, '.aka'));
        victim = realpathSync(target);
        return runHook(
          hook.name,
          hook.argv,
          home,
          // `transcriptPath` is what makes this a valid reconcile trigger, which
          // `post-tool-use` and `stop` need before they load config at all —
          // without it they return early and never reach the warning. Pointed at
          // a path that does not exist, the way the pre-tool-use e2e already
          // does: the reconcile spawn is throttled, detached and best-effort, so
          // it finds nothing and this row never waits on it.
          JSON.stringify({
            toolCall: { name: 'run_command', args: { CommandLine: 'echo hello' } },
            stepIdx: 0,
            conversationId: 'conv-symlinked',
            transcriptPath: '/tmp/does-not-exist/transcript.jsonl',
            workspacePaths: ['/tmp'],
          }),
        );
      }, `aka-agy-failopen-${hook.name}-symlink-`);

      // The decision first: a warning mixed into stdout would be invalid JSON, which
      // costs the user their tool call before Antigravity 1.5.25.
      expect(soleObject(run)).toEqual(hook.failOpen);
      // …and the redirection is really surfaced, on stderr.
      expect(run.stderr).toContain('is a symlink');
      expect(run.stderr).toContain(victim);
      expect(run.stderr).toContain('NOT owner-only');
    });
  },
  60_000,
);

// ─── Enforcement, as the counterpart to the fault rows above ────────────────
//
// Every case above proves the hook says something when it CANNOT decide. This
// pair proves what it says when it can — and specifically that the capture
// declares this host's fields unrewritable, which nothing else here reaches.
//
// A positive control in the strict sense: with `rewritable: true` planted in
// the hook, a redact policy resolves to a redact, the decision module denies it
// as it always did, and every other case in this package still passes. The
// whole point of the change these guard is that a redact this host cannot
// perform now follows `redactFallback` — so the shipped default lets the call
// through, and only a row driving a real finding can see it.
const RULE_ID = 'secrets/twilio-key';
function secretFixture(): { namespace: string; packId: string; example: string } {
  const pack = bundledDetections().find((p) => p.rules.some((r) => r.id === RULE_ID));
  const example = pack?.rules.find((r) => r.id === RULE_ID)?.examples?.[0];
  if (pack === undefined || example === undefined) {
    throw new Error(`bundled rule ${RULE_ID} is missing from the pack registry or has no example`);
  }
  return { namespace: pack.namespace, packId: pack.packId, example };
}
const FIXTURE = secretFixture();
// The rule's example is a placeholder (a repeating digit run), and a block on a
// fabricated provider token is lowered to a warn, so the value carried is
// shaped like an issued token instead.
const SECRET = ISSUED_TWILIO_SID;

function seedPolicy(home: string, policy: BuiltinPolicyId): void {
  const db = openLocalDatabase(join(home, '.aka', 'data'));
  try {
    db.installedPacks.recordInventory(bundledDetections());
    db.installedPacks.setPolicy(FIXTURE.namespace, FIXTURE.packId, policy);
  } finally {
    db.close();
  }
}

function runPreToolUse(
  home: string,
  toolCall: unknown = { name: 'run_command', args: { CommandLine: `deploy ${SECRET}` } },
) {
  return runHook(
    'pre-tool-use',
    [],
    home,
    JSON.stringify({
      toolCall,
      stepIdx: 0,
      conversationId: 'conv-enforce',
      workspacePaths: ['/tmp'],
    }),
  );
}

describe('pre-tool-use enforcement — a redact this host cannot perform', () => {
  it('LETS THE CALL THROUGH under the shipped warn fallback', () => {
    const run = withTempHome((home) => {
      seedPolicy(home, 'redact');
      return runPreToolUse(home);
    }, 'aka-agy-enforce-redact-');

    // Allow, not deny: this host has no way to mask an argument, the workspace
    // has not chosen `block`, so the command runs. Before the fallback existed
    // this was an unconditional deny.
    expect(soleObject(run)).toEqual({ decision: 'allow' });
  });

  it('denies under an explicit block policy, so the row is not vacuous', () => {
    // The control. Without it, a hook that allowed EVERYTHING would satisfy the
    // case above — and so would a rule that stopped being detected at all.
    const run = withTempHome((home) => {
      seedPolicy(home, 'block');
      return runPreToolUse(home);
    }, 'aka-agy-enforce-block-');

    const decided = soleObject(run) as { decision: string; reason?: string };
    expect(decided.decision).toBe('deny');
    expect(decided.reason ?? '').toContain(RULE_ID);
  });

  it.each([
    ['write_file', { Path: '/tmp/a.txt', Content: `sid = ${SECRET}` }],
    ['edit_file', { Path: '/tmp/a.txt', Target: 'a', Replacement: `sid = ${SECRET}` }],
    [
      'edit_file',
      {
        Path: '/tmp/a.txt',
        Edits: [
          { Target: 'a', Replacement: 'b' },
          { Target: 'c', Replacement: `sid = ${SECRET}` },
        ],
      },
    ],
  ])('denies %s when a text it writes is blocked', (name, args) => {
    const run = withTempHome((home) => {
      seedPolicy(home, 'block');
      return runPreToolUse(home, { name, args });
    }, 'aka-agy-enforce-file-');

    const decided = soleObject(run) as { decision: string; reason?: string };
    expect(decided.decision).toBe('deny');
    expect(decided.reason ?? '').toContain(RULE_ID);
  });

  it('allows an edit that removes the value', () => {
    const run = withTempHome((home) => {
      seedPolicy(home, 'block');
      return runPreToolUse(home, {
        name: 'edit_file',
        args: { Path: '/tmp/a.txt', Target: `sid = ${SECRET}`, Replacement: 'sid =' },
      });
    }, 'aka-agy-enforce-remove-');

    expect(soleObject(run)).toEqual({ decision: 'allow' });
  });
});

// Another process may write for longer than the store waits. The rules can still be
// read then, so a call is decided as ever.
describe('pre-tool-use while another connection writes to the store', () => {
  it('denies a blocked value, and allows a clean command without a notice', () => {
    const [refused, clean] = withTempHome((home) => {
      seedPolicy(home, 'block');
      const holder = new DatabaseSync(join(home, '.aka', 'data', 'aka.db'));
      holder.exec('BEGIN IMMEDIATE');
      try {
        return [
          runPreToolUse(home),
          runPreToolUse(home, { name: 'run_command', args: { CommandLine: 'ls -la' } }),
        ] as const;
      } finally {
        holder.exec('ROLLBACK');
        holder.close();
      }
    }, 'aka-agy-locked-');

    const decided = soleObject(refused) as { decision: string; reason?: string };
    expect(decided.decision).toBe('deny');
    expect(decided.reason ?? '').toContain(RULE_ID);
    expect(soleObject(clean)).toEqual({ decision: 'allow' });
    expect(clean.stderr).not.toContain('could not open its local store');
  }, 60_000);
});

// ─── The one deliberate refusal: a field too large to scan in time ──────────
//
// A field at or above the large-input threshold is scanned in a worker under a
// deadline that ends inside the fail-open watchdog, and one whose scan does not
// finish DENIES the call with a reason, rather than being allowed. Every fault
// row above still prints an allow, oversized stdin included: none of them is a
// field the hook finished reaching. This is the one payload the hook writes
// because it could NOT decide, so it is pinned beside them.
//
// The worker is made unavailable by REMOVING it from a copy of the built
// scripts — the state an install that never shipped it is in — so the refusal
// is deterministic rather than a race against a slow scan. The same payload
// against the intact build is the control: the field is benign, so a deny there
// would mean the bound itself, not the missing worker, decided.
describe('pre-tool-use — a field too large to scan in time is denied, not allowed', () => {
  const LARGE = `${'lorem ipsum dolor sit amet '.repeat(Math.ceil(LARGE_INPUT_THRESHOLD_CHARS / 27))}end`;
  const payload = JSON.stringify({
    toolCall: { name: 'run_command', args: { CommandLine: `echo ${LARGE}` } },
    stepIdx: 0,
    conversationId: 'conv-too-large',
    workspacePaths: ['/tmp'],
  });

  it('with no worker to scan it → an explicit deny naming the reason, exit 0', () => {
    const run = withTempHome((dir) => {
      const scriptsDir = join(dir, 'scripts');
      cpSync(SCRIPTS_DIR, scriptsDir, { recursive: true });
      rmSync(join(scriptsDir, 'scan-worker.js'));
      // The copy is what the case rests on: with the worker still there the
      // field would be scanned and the assertion below would read backwards.
      expect(existsSync(join(scriptsDir, 'scan-worker.js'))).toBe(false);
      const home = join(dir, 'home');
      mkdirSync(home);
      return runHook('pre-tool-use', [], home, payload, scriptsDir);
    }, 'aka-agy-no-worker-');

    expect(soleObject(run)).toEqual({
      decision: 'deny',
      reason: tooLargeToScanMessage('run_command call'),
    });
    // None of the field's text rides back on the refusal.
    expect(run.stdout).not.toContain('lorem ipsum');
  });

  it('with the worker in place → scanned, and benign, so allowed', () => {
    const run = withTempHome(
      (home) => runHook('pre-tool-use', [], home, payload),
      'aka-agy-with-worker-',
    );
    expect(soleObject(run)).toEqual({ decision: 'allow' });
  });
});

// With no worker a custom rule cannot be time-checked, so it is left out and the
// call goes on. The count is written by a detached process, so it is waited for.
describe('pre-tool-use — a call that ran without a custom rule is counted', () => {
  function drive(home: string, scriptsDir?: string, extra = ''): unknown {
    const db = openLocalDatabase(join(home, '.aka', 'data'));
    try {
      db.installedPacks.recordInventory([...bundledDetections(), CUSTOM_PACK]);
      db.installedPacks.setPolicy(CUSTOM_PACK.namespace, CUSTOM_PACK.packId, 'block');
      db.installedPacks.setPolicy('aka', 'secrets', 'block');
      if (scriptsDir === undefined) trustCustomRule(db, ruleProbeKey);
    } finally {
      db.close();
    }
    const input = JSON.stringify({
      toolCall: { name: 'run_command', args: { CommandLine: `echo ${CUSTOM_VALUE} ${extra}` } },
      stepIdx: 0,
      conversationId: 'conv-skipped-rule',
      workspacePaths: ['/tmp'],
    });
    return soleObject(runHook('pre-tool-use', [], home, input, scriptsDir));
  }

  it('with no worker → allowed, and counted once', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'aka-agy-skipped-rule-'));
    try {
      const scriptsDir = join(dir, 'scripts');
      cpSync(SCRIPTS_DIR, scriptsDir, { recursive: true });
      rmSync(join(scriptsDir, 'scan-worker.js'));
      const home = join(dir, 'home');
      mkdirSync(home);
      expect(drive(home, scriptsDir)).toEqual({ decision: 'allow' });
      await vi.waitFor(
        () => {
          expect(readHookFailOpens(join(home, '.aka', 'data'))).toMatchObject({
            failOpens: 1,
            reasons: { 'rules-skipped': 1 },
          });
        },
        { timeout: 15_000, interval: 50 },
      );
    } finally {
      removeTree(dir);
    }
  }, 30_000);

  it('with no worker, refused by another rule → nothing counted', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aka-agy-refused-rule-'));
    try {
      const scriptsDir = join(dir, 'scripts');
      cpSync(SCRIPTS_DIR, scriptsDir, { recursive: true });
      rmSync(join(scriptsDir, 'scan-worker.js'));
      const home = join(dir, 'home');
      mkdirSync(home);
      expect(drive(home, scriptsDir, ISSUED_TWILIO_SID)).toMatchObject({ decision: 'deny' });
      // A count is written by a detached process; this gives a wrong one time to land.
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2_000);
      expect(readHookFailOpens(join(home, '.aka', 'data'))).toBeNull();
    } finally {
      removeTree(dir);
    }
  }, 30_000);

  it('with the worker in place → denied by the rule', () => {
    const answer = withTempHome((home) => drive(home), 'aka-agy-custom-rule-');
    expect(answer).toMatchObject({ decision: 'deny' });
  });
});
