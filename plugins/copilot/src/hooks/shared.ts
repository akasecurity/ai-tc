// GitHub Copilot stdio helpers — the only host-specific glue this adapter
// keeps. Detection, policy and persistence live in @akasecurity/plugin-sdk;
// these just move bytes between the host and the runtime.
//
// Four things differ from the Claude Code / Codex siblings, and all four are
// load-bearing:
//
//  1. THE EXIT CODE IS WHAT FAILS CLOSED — NOT THE SILENCE. On the Copilot CLI
//     `preToolUse` is the one fail-closed event, and the hooks reference is
//     specific about which channel that is: a non-zero exit other than 2
//     "denies the tool call", exit 2 denies and merges any stdout JSON into the
//     deny "even if that JSON reports `permissionDecision: \"allow\"`", and
//     "Timeouts are fail-open for every event, including `preToolUse`". Empty
//     stdout is in none of those: the same reference's `preToolUse` decision
//     table says "Empty output uses default behavior", which hands the call to
//     the host's own permission flow. So silence IS the no-opinion here,
//     exactly as CLAUDE.md §1 defines fail-open, and what this module has to
//     guarantee is the EXIT CODE.
//
//  2. NO FAILURE PATH EVER EXITS NON-ZERO. That is the whole of the fail-open
//     guarantee on this host. On the CLI a non-zero exit from `preToolUse`
//     denies; under VS Code exit 2 is the BLOCK channel. An accidental 2 from
//     an unhandled rejection would block a call by a route nothing decided.
//     The one exit 2 is VS Code's prompt block, written only when the prompt
//     handler RETURNS a `VsCodePromptBlock` — a reached verdict, never a
//     throw, a decline or the watchdog (see `runHookFailOpen`).
//
//  3. THIS ADAPTER NEVER EMITS AN ALLOW ON THE CLI. `permissionDecision:
//     "allow"` is a VERDICT — it decides that the tool executes — so printing
//     one on every clean call pre-approves the calls the user's own Copilot
//     settings would have prompted about, which is a control plane widening the
//     permissions it was installed to narrow. `CliPermissionDecisionOutput`
//     therefore carries `'deny'` alone, so an allow on that dialect is a
//     compile error rather than a convention. VS Code's shape keeps `'allow'`
//     because that host requires the verdict ALONGSIDE `updatedInput` for a
//     rewrite to be carried at all.
//
//  4. TWO DIALECTS SHARE ONE `emit`. The narrowed `HookOutput` union below
//     spans both; see `./dialect.ts` for how a payload is placed.

import { spawn } from 'node:child_process';
import { isAbsolute, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

import type { HookFailOpenReason } from '@akasecurity/plugin-sdk';
import { resolveRepoAttribution } from '@akasecurity/plugin-sdk';
import type { EventMetadata } from '@akasecurity/schema';

import type { Dialect, ToolCall } from './dialect.ts';
import { readCwd, readSessionId } from './dialect.ts';
import { readEventName } from './event-name.ts';
import { recordHookRun } from './recording.ts';

/**
 * The watchdog `runHookFailOpen` races the hook body against.
 *
 * `hooks.json` registers `timeoutSec: 30`, this host's documented default, and
 * this sits comfortably under it — the same ratio Antigravity's 8s keeps under
 * its 10s. The margin is reserved for `emit`'s awaited flush, which sits
 * OUTSIDE the race by design and is therefore unbounded on a stalled pipe. 30s
 * is more headroom than Antigravity's 10s; it is not a different property.
 */
export const WATCHDOG_MS = 24_000;

// What the watchdog resolves with: a value no body can return, so a body that
// resolves `undefined` (declining to decide) is never mistaken for one that ran
// out of time.
const WATCHDOG_FIRED: unique symbol = Symbol('watchdog fired');

/**
 * The built fail-open counting child's filename, resolved as a sibling of the
 * running hook script.
 *
 * Exported so the spawn and the build check read one string. The published
 * plugin ships `scripts/` only, so this resolves against the bundle rather than
 * the source tree.
 */
export const FAIL_OPEN_COUNT_SCRIPT_NAME = 'fail-open-count.js';

export async function readStdin(): Promise<string> {
  return new Promise<string>((resolve) => {
    let data = '';
    let settled = false;

    const finish = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      process.stdin.removeListener('data', onData);
      process.stdin.removeListener('end', finish);
      resolve(data);
    };
    const onData = (chunk: string): void => {
      data += chunk;
    };
    // A stalled or never-closed stdin must not hang the hook past the host's
    // own timeout: settle with whatever arrived and let the caller fail open.
    const timer = setTimeout(finish, 5_000);

    process.stdin.setEncoding('utf8');
    process.stdin.on('data', onData);
    process.stdin.on('end', finish);
    // An unhandled 'error' here would be an uncaughtException, not a
    // rejection — settle instead so the hook still exits 0.
    process.stdin.on('error', finish);
  });
}

export function parseJson(raw: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export function getString(record: Record<string, unknown>, key: string): string | undefined {
  const value = record[key];
  return typeof value === 'string' ? value : undefined;
}

// ─── The wire ────────────────────────────────────────────────────────────────

/**
 * The CLI's `preToolUse` verdict. Two of the host's three values are
 * deliberately absent.
 *
 * `allow` is absent because emitting one is a DECISION that the tool executes,
 * not a way of saying nothing: the reference's own `permissionRequest` carve-out
 * ("a hook `allow` does not pre-approve the request or short-circuit the user
 * prompt" — stated there as the exception for sandbox escapes) is what says what
 * an allow does everywhere it is not excepted. A control plane that printed one
 * per clean call would suppress prompts the user's own settings would have
 * raised. Saying nothing is how this adapter declines to decide; see the header.
 *
 * `ask` is absent because it is not a third OUTCOME here: in non-interactive
 * mode it was observed resolving to `denied-no-approval-rule-and-could-not-
 * request-from-user` after a ~25s stall, i.e. a deny that costs most of the hook
 * budget first. A policy that wants a deny emits one.
 */
export interface CliPermissionDecisionOutput {
  // Recorded: a deny returned this way with exit 0 blocked the call.
  permissionDecision: 'deny';
  permissionDecisionReason?: string;
}

/**
 * The CLI's input rewrite. Observed to replace the executed shell command.
 *
 * No `systemMessage`: the reference documents exactly three `preToolUse` output
 * fields — `permissionDecision`, `permissionDecisionReason` and `modifiedArgs` —
 * and the string `systemMessage` appears nowhere in it. A message put here would
 * be dropped by the host, so anything this adapter wants to SAY on the CLI goes
 * out as a progress line instead (see `progressLine`), with a copy on stderr.
 * See `PreToolUseDecision.notice` in ./pre-tool-use-decision.ts.
 */
export interface CliModifiedArgsOutput {
  modifiedArgs: Record<string, unknown>;
}

/** The CLI's output rewrite, for `postToolUse`. Documented; not observed. */
export interface CliModifiedResultOutput {
  modifiedResult: Record<string, unknown>;
}

/** VS Code's `PreToolUse` verdict and its input rewrite, which share a field. */
export interface VsCodePreToolUseOutput {
  hookSpecificOutput: {
    hookEventName: 'PreToolUse';
    permissionDecision: 'allow' | 'deny';
    permissionDecisionReason?: string;
    // Validated against the tool's own input schema, and LAST HOOK WINS — a
    // user's or repo's own hook returning one discards this.
    updatedInput?: Record<string, unknown>;
  };
  systemMessage?: string;
}

/** VS Code's only channel on a tool RESULT: block it, or say something. */
export interface VsCodeBlockOutput {
  decision: 'block';
  additionalContext?: string;
  systemMessage?: string;
}

/**
 * A message with no verdict attached — VS Code's warn channel, and that host's
 * only one.
 *
 * NOT the CLI's: `systemMessage` is not among the three output fields that
 * reference documents for `preToolUse`, so the same object there would be a
 * payload the host drops. On the CLI a warn goes out as a progress line (see
 * `progressLine`), which the host strips before parsing, so the hook output
 * stays empty: the no-opinion the header describes. A copy goes to stderr.
 *
 * Neither is RECORDED reaching a human on that host. The progress line is the
 * reference's documented timeline channel and has not been observed rendered.
 * The stderr copy was observed NOT to reach the screen: a recorded Copilot
 * CLI 1.0.98 `-p` session showed an exit-0 hook's stderr only in its debug
 * log, as `[rust:hooks] [hook stderr] …` lines with debug logging enabled.
 *
 * Under VS Code this field was recorded reaching only the "GitHub Copilot Chat
 * Hooks" output channel, never the chat.
 * `skills/setup/SKILL.md` carries the same caveat on the user-facing side, and
 * the two must not drift apart.
 */
export interface SystemMessageOutput {
  systemMessage: string;
}

/**
 * Everything this adapter is allowed to write to stdout.
 *
 * `emit` takes this union rather than `unknown` for the reason the Claude Code
 * sibling's does: a payload outside it then cannot reach the wire at all, and
 * a widening back to `unknown` fails `test/hook-output-shapes.test.ts` rather
 * than shipping.
 *
 * Its six shapes are the CLI's `permissionDecision`, `modifiedArgs` and
 * `modifiedResult`, VS Code's `hookSpecificOutput` and `decision`, and the bare
 * `systemMessage` that VS Code alone accepts. That enumeration is DERIVED in the test
 * rather than remembered here — each variant is named by its one required key,
 * the count word is read out of this sentence, and both are driven against the
 * union in both directions. A seventh variant fails that test until this
 * sentence names it.
 *
 * The CLI's progress lines are not among them. `emit` writes them ahead of the
 * object, and the host removes them before it parses what is left, so they
 * are never the hook's output (see `CliProgressLine`).
 */
export type HookOutput =
  | CliPermissionDecisionOutput
  | CliModifiedArgsOutput
  | CliModifiedResultOutput
  | VsCodePreToolUseOutput
  | VsCodeBlockOutput
  | SystemMessageOutput;

/**
 * VS Code's prompt-stop channel, which is not a stdout payload: the hook exits
 * 2 and the reason goes to stderr. VS Code documents exit 2 as the blocking
 * exit for every agent-mode event, and on `UserPromptSubmit` it stops the
 * prompt from being sent.
 *
 * Only a decision returned by the VS Code-dialect prompt handler can be one:
 * `runHookFailOpen`'s `failOpen` takes a `HookOutput`, so no failure path —
 * a throw, a decline, the watchdog — can reach exit 2. The Copilot CLI reads a
 * non-zero exit from `preToolUse` as a deny, so the CLI dialect never returns
 * one either.
 */
export interface VsCodePromptBlock {
  promptBlock: string;
}

/** What a hook body may return: a stdout payload, or VS Code's prompt block. */
export type HookVerdict = HookOutput | VsCodePromptBlock;

/** The exit code `runHookFailOpen` ends a `VsCodePromptBlock` with. */
export const PROMPT_BLOCK_EXIT_CODE = 2;

export function isPromptBlock(verdict: HookVerdict): verdict is VsCodePromptBlock {
  return 'promptBlock' in verdict;
}

// ─── Progress lines: the CLI's one documented user-visible hook output ──────

/**
 * A display-only status line for the Copilot CLI timeline.
 *
 * The hooks reference ("Progress messages", under command hooks) documents
 * it for EVERY command hook: "Command hooks can emit progress status lines to
 * the CLI timeline while executing", "Progress messages are display-only and
 * do not affect hook output or decision logic", and the CLI "scans stdout
 * line-by-line … Any line that, after trimming, is a single complete JSON
 * object with `"type": "progress"` is consumed as a progress event and
 * removed from the hook's output stream". What remains is parsed as the hook
 * output, so a progress line beside a decision is the documented "intended
 * pattern", and a progress line ALONE leaves an empty output, which is the
 * "default behavior" — still no verdict. Shipped in Copilot CLI 1.0.55.
 *
 * It is NOT a `HookOutput` variant, because the host does not read it as one:
 * it never reaches the parser that reads the decision.
 *
 * CLI dialect only. VS Code's own hooks reference documents no progress line,
 * and nothing says its harness strips one, so beside a deny or a rewrite there
 * an extra line could leave stdout unparseable and cost the decision.
 *
 * Documented, not yet observed: no recording shows one rendered. See
 * `test/fixtures/cli/README.md`.
 */
export interface CliProgressLine {
  type: 'progress';
  message: string;
}

/**
 * One progress line, newline-terminated. `JSON.stringify` escapes any newline
 * inside the message, which matters: the reference recognises a progress
 * object only when it is valid JSON on a single line, and a multi-line one is
 * left in the output stream, where it breaks the decision's `JSON.parse`.
 */
export function progressLine(message: string): string {
  const line: CliProgressLine = { type: 'progress', message };
  return `${JSON.stringify(line)}\n`;
}

// The notices a CLI-dialect hook body produced, in order, waiting for
// `runHookFailOpen` to write them ahead of the decision. A queue rather than a
// direct stdout write so that the one awaited write carries both: a separate
// unawaited write could be dropped by `process.exit(0)` on a pipe that does
// not complete synchronously, and a handler driven in-process (as the test
// suites drive them) must not write to the real stdout at all.
const queuedProgress: string[] = [];

/**
 * Take every queued progress message, leaving the queue empty.
 *
 * Exported for the in-process handler tests, which read what a handler
 * queued, and for `runHookFailOpen`, which writes it.
 */
export function takeQueuedProgress(): string[] {
  return queuedProgress.splice(0, queuedProgress.length);
}

/**
 * Write a notice where this dialect has somewhere to put it.
 *
 * `message` is passed WITHOUT a trailing newline. It always goes to stderr,
 * and on the CLI dialect it is also queued as a progress line for stdout.
 *
 * stderr alone is not enough on the CLI. A recorded Copilot CLI 1.0.98 `-p`
 * session showed an exit-0 hook's stderr only in the debug log, never in the
 * CLI's own output. It is kept because it is that log's trace, and because it
 * is where the SDK's rule-quarantine line already goes.
 *
 * Under VS Code a notice that has a payload to ride carries it as
 * `systemMessage` instead, and its callers return that rather than calling
 * this. What reaches here on that dialect, or with no dialect, is stderr only.
 *
 * The rest of this note is about the stderr write. stdout carries at most one
 * JSON object and the host parses it, so a message cannot simply be appended
 * beside a verdict. The progress line is the one exception, because the CLI
 * strips it before parsing.
 *
 * The newline this adds to `message` is the
 * opposite convention from `storeRedirectedMessage`'s direct `write(...)` in
 * ./store-health.ts — that string carries its own. Stated because the two sit in
 * one package: route a self-terminated message through here and it gains a blank
 * line.
 *
 * NOT awaited, unlike `emit`, and the reason it is safe is a SIZE bound rather
 * than a flush. `runHookFailOpen` ends in `process.exit(0)`, which does not
 * drain a pending pipe write, so a queued write is dropped — the same hazard
 * `warnIfStoreRedirected` records with measurements: on a pipe, 65,000 bytes
 * returns true and arrives whole, 200,000 returns false and delivers 65,536.
 * Every notice reaching here is a rule-id list or a store path, hundreds of
 * bytes, so the queued case is unreachable. A notice that could approach the
 * ~64KB buffer — a per-finding dump, a file body — needs an awaited write
 * instead, not a longer message.
 *
 * Best-effort by construction: a hook must never fail over a notice. `write` is
 * a parameter so both branches are drivable without capturing a real fd.
 */
export function writeNotice(
  message: string,
  dialect: Dialect | undefined,
  write: (text: string) => void = (text) => void process.stderr.write(text),
): void {
  try {
    write(`${message}\n`);
  } catch {
    // Advisory by construction — a notice must not cost the caller its exit 0.
    // A hook that died here would exit non-zero, which on the CLI is a DENY:
    // the one outcome worse than losing the notice.
  }
  // Queued after the stderr write and independently of it, so a stderr that
  // throws does not cost the one copy the user can see.
  if (dialect === 'cli') queuedProgress.push(message);
}

/**
 * A writer for text that carries its OWN trailing newline, such as
 * `storeRedirectedMessage`, routed the way `writeNotice` routes a notice:
 * stderr always, and a progress line on the CLI dialect. The newline is
 * trimmed from the progress copy, since a progress message is one line's
 * content rather than a line.
 *
 * Never throws, for `writeNotice`'s reason.
 */
export function noticeWriter(dialect: Dialect | undefined): (text: string) => void {
  return (text) => {
    try {
      process.stderr.write(text);
    } catch {
      // See writeNotice.
    }
    if (dialect === 'cli') queuedProgress.push(text.trimEnd());
  };
}

// Hook output protocol: write one JSON object to stdout and exit 0, preceded
// by any progress lines (see `progressLine`), each on its own line.
//
// The flush must be awaited: hook entries exit right after main(), and exit
// does not wait for pending pipe writes — anything past the ~64KB pipe buffer
// is dropped and the host reads a truncated object as invalid JSON.
//
// The progress lines and the object go out in ONE write, so they cannot be
// reordered or split by an exit between them.
export function emit(output: HookOutput, progress: readonly string[] = []): Promise<void> {
  return writeStdout(`${progress.map(progressLine).join('')}${JSON.stringify(output)}`);
}

/**
 * Write progress lines with no decision after them. What remains of stdout
 * once the host strips them is empty, which the reference reads as "default
 * behavior": a hook that says this and nothing else has still reached no
 * verdict.
 */
export function emitProgress(progress: readonly string[]): Promise<void> {
  return writeStdout(progress.map(progressLine).join(''));
}

function writeStdout(text: string): Promise<void> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (): void => {
      if (settled) return;
      settled = true;
      resolve();
    };
    // Same hazard as readStdin: an unhandled 'error' on stdout (e.g. EPIPE if
    // the caller closed its end) is an uncaughtException, not a rejection —
    // resolve instead so the hook still exits 0 rather than crashing on write.
    // Deliberately never removed: a hook process exits right after, so one
    // leftover no-op listener is free.
    process.stdout.on('error', finish);
    process.stdout.write(text, finish);
  });
}

/** Write to stderr and settle on the flush or an error, never rejecting. */
function writeStderr(text: string): Promise<void> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (): void => {
      if (settled) return;
      settled = true;
      resolve();
    };
    process.stderr.on('error', finish);
    try {
      process.stderr.write(text, finish);
    } catch {
      finish();
    }
  });
}

/**
 * Run a hook body so the host is left with a VALID exit code rather than a
 * crash.
 *
 * A body that reaches a decision has it forwarded verbatim, which is how
 * `preToolUse` denies, and a returned `VsCodePromptBlock` ends in exit 2,
 * which is how a VS Code prompt is stopped. A body that reaches none — it
 * threw, it declined (returned undefined), or it outran the watchdog — writes
 * **nothing** and still exits 0. On every host this package speaks to, that is the no-opinion:
 * the Copilot CLI's reference documents empty `preToolUse` output as "default
 * behavior", and VS Code treats anything but exit 2 as non-blocking. What must
 * never happen is a non-zero exit, which on the CLI is a deny — so the
 * try/catch and the watchdog exist to protect the EXIT CODE, not to manufacture
 * a payload.
 *
 * `failOpen` is therefore optional and every shipped hook omits it. It stays in
 * the signature because it is the seam the wrapper's own suite drives the
 * "a payload was written" branch through, and because a future event on a host
 * that genuinely denies on silence would need one.
 *
 * THE BOUND IS WHAT YIELDS, and it is not a detail — a path it does not cover
 * is a denied tool call. The watchdog is a `setTimeout`, so it fires only when
 * the event loop gets a turn, and a body that blocks this thread cannot be
 * preempted from this thread. (`main()` is the first element of the race, so it
 * is invoked before the timer is armed: a body that blocks before its first
 * `await` runs with no timer pending at all.) A block that clears inside the
 * host's own 30s (`hooks.json`) still emits and still exits 0 — the denial
 * needs the block to outlast the HOST, not merely the watchdog.
 *
 * Two blocking stretches sit on the capture path and compose. `openLocalDatabase`
 * is synchronous `node:sqlite`, and its `PRAGMA busy_timeout = 2000` is charged
 * PER contended statement rather than once per open — the migration probe, the
 * repository prepares and every later write each pay it, and the `preToolUse`
 * body loops a capture per scannable field, so the reachable total is a
 * multiple of 2s, not 2s. Only an open that waited out another writer's lock
 * (`readWhileLocked`) shortens the wait of the statements after it. (Three
 * processes share one `aka.db` by design.) The fast-path `scan()` is the
 * other: in-process and synchronous whenever the effective ruleset carries no
 * pulled or custom regex rule.
 *
 * `emit` is outside the race as well, so a full or stalled pipe has no deadline
 * at all — and on that one path the closing `process.exit(0)` is never reached
 * either, since `emit` settles only on stdout's completion callback or its
 * error event. Bounding any of this needs the work moved off the thread, not a
 * longer timer here.
 *
 * Two of the three no-verdict paths are FAILURES, and only those two are
 * counted for `aka status`: a body that threw (synchronously or not) and a body
 * that outran the watchdog. Declining to decide is an ordinary answer and is
 * not counted, and neither is a body that returned its own decision. A failure
 * is otherwise invisible — it writes nothing and exits 0, exactly like a clean
 * call — so the count is the one local trace that a hook is not scanning. It is
 * asked for once per run, after the payload (if any) has been written and
 * before `process.exit(0)`, so it never delays the payload — and it is taken by
 * a DETACHED CHILD, so the exit never waits on it either. The tally write is
 * synchronous filesystem work nothing can interrupt; on a wedged home it would
 * hold this process past the watchdog and up to the host's own timeout.
 * Neither a worker thread nor async `fs` would bound that, since exiting waits
 * on both, so the write happens in a process this one does not wait for.
 *
 * `reason` is the name a failure is counted under, and each hook gives its own.
 *
 * `watchdogMs` is a parameter so those timing properties can be driven in
 * milliseconds rather than seconds, and `countFailOpen` so the counting can be
 * observed without starting a process; every shipped hook takes both defaults.
 *
 * Never rejects, and never returns to its caller.
 */
export async function runHookFailOpen(
  main: () => Promise<HookVerdict | undefined>,
  reason: HookFailOpenReason,
  failOpen?: HookOutput,
  watchdogMs: number = WATCHDOG_MS,
  countFailOpen: (reason: HookFailOpenReason) => void = spawnFailOpenCount,
): Promise<never> {
  let output: HookVerdict | undefined = failOpen;
  let failed = false;
  let watchdog: ReturnType<typeof setTimeout> | undefined;
  try {
    const decided = await Promise.race([
      main(),
      new Promise<typeof WATCHDOG_FIRED>((resolve) => {
        watchdog = setTimeout(() => {
          resolve(WATCHDOG_FIRED);
        }, watchdogMs);
      }),
    ]);
    if (decided === WATCHDOG_FIRED) failed = true;
    else if (decided !== undefined) output = decided;
  } catch {
    // Fail-open: never break the user's session. `output` is still `failOpen`.
    failed = true;
  } finally {
    // Cleared rather than left pending: a live timer would hold the event loop
    // open past the emit below on a fast path that never raced it.
    if (watchdog !== undefined) clearTimeout(watchdog);
  }
  // Nothing to say is said by writing nothing. Guarding the emit rather than
  // emitting an empty object matters: `{}` is a payload the host parses, and on
  // `preToolUse` the reference merges stdout JSON into a deny on exit 2 — so a
  // placeholder object is never equivalent to silence.
  //
  // Progress lines are written on either branch. They are not a payload: the
  // CLI strips them before it parses the output, so on their own they leave
  // the no-opinion in place. What was queued when the watchdog fired is
  // written too; a body still running after that queues nothing that is read.
  const progress = takeQueuedProgress();
  // VS Code's prompt block: the reason on stderr and exit 2, nothing on stdout.
  // Reached only from a decision the body returned, never from a failure.
  if (output !== undefined && isPromptBlock(output)) {
    await writeStderr(`${output.promptBlock}\n`);
    return process.exit(PROMPT_BLOCK_EXIT_CODE);
  }
  try {
    if (output !== undefined) await emit(output, progress);
    else if (progress.length > 0) await emitProgress(progress);
  } catch {
    // stdout is gone; exiting 0 is all that is left to try.
  }
  if (failed) {
    // Guarded here as well as inside the default: a throw at this point would
    // skip the exit below and reject the entry's top-level await, which exits
    // non-zero — a deny on the CLI's `preToolUse`.
    try {
      countFailOpen(reason);
    } catch {
      // A fail-open that cannot be counted is still a fail-open.
    }
  }
  process.exit(0);
}

/**
 * Start the detached child that counts one fail-open exit, and return without
 * waiting on it.
 *
 * `detached` + `unref()` is what lets the child outlive a hook that exits on
 * the next line. The child resolves the home and writes the tally itself, so
 * nothing that can stall runs in the hook process. `reason` is its one argument.
 *
 * NEVER THROWS. A throw would cost the hook its answer or its exit code.
 */
export function spawnFailOpenCount(
  reason: HookFailOpenReason,
  scriptUrl: URL = new URL(FAIL_OPEN_COUNT_SCRIPT_NAME, import.meta.url),
): void {
  try {
    const child = spawn(process.execPath, [fileURLToPath(scriptUrl), reason], {
      detached: true,
      stdio: 'ignore',
    });
    // MANDATORY, not defensive. libuv reports some spawn failures (EAGAIN,
    // EMFILE, EACCES, ENOENT) by emitting 'error' on a LATER tick rather than by
    // throwing, and an unhandled 'error' on an EventEmitter is rethrown as an
    // uncaughtException — a non-zero exit, and so a deny on the CLI's
    // `preToolUse`, if it lands before the exit.
    child.on('error', () => {
      // Nothing to do about a count that could not be started.
    });
    child.unref();
  } catch {
    // A count that cannot be started is a lost count, never a denied call.
  }
}

// ─── The in-process handler seam ─────────────────────────────────────────────

/**
 * Where a hook handler reads the machine from, for a caller that is not the
 * host. Every field defaults to the real machine, so the entry passes nothing.
 */
export interface HookHandlerOptions {
  /** The AKA home the store and settings live under. Defaults to `~/.aka`. */
  akaHome?: string | undefined;
  /** The home directory host config is read under. Defaults to the OS home. */
  homeDir?: string | undefined;
  /**
   * Where a bounded scan's worker script lives. Defaults to the one beside the
   * running script. A location with no worker in it is an install that never
   * shipped one, which is how a caller drives the large-input refusal without
   * racing a slow scan.
   */
  scanWorkerUrl?: URL | undefined;
  /**
   * Counts one partial scan in the hook fail-open tally. Defaults to
   * {@link spawnFailOpenCount}, the detached child a fail-open exit is counted
   * through, so the count never holds the hook up.
   */
  countFailOpen?: ((reason: HookFailOpenReason) => void) | undefined;
}

/**
 * Count content the host received with part of it unscanned, in the same
 * tally a fail-open exit is counted in.
 *
 * Called on the SUCCESS path, by a hook that goes on to emit what it decided
 * about the part it did scan — so it never throws, since a throw here would
 * cost the hook that answer. Stdout and the exit code are untouched.
 */
export function countFailOpen(
  reason: HookFailOpenReason,
  count: (reason: HookFailOpenReason) => void = spawnFailOpenCount,
): void {
  try {
    count(reason);
  } catch {
    // A partial scan that cannot be counted is still a partial scan.
  }
}

/**
 * A hook's whole body, minus the process: the event token argv carried (see
 * ./event-name.ts), the raw stdin text, and where to find the machine. It
 * answers the one object to emit, or `undefined` for silence.
 *
 * A handler reads neither the event token nor stdin itself and never exits,
 * so a test drives it in-process against a temp home. The entry script is
 * `runHookEntry(handler, reason)` and nothing else.
 *
 * Those two are the only process inputs lifted into parameters. A handler may
 * still read the rest of argv: `runSessionStart` takes the plugin manifest path
 * from argv[3] (`harnessVersionFromArgv`), and in-process that slot holds
 * whatever the test runner was started with — so a handler test should not
 * assert on anything derived from it.
 */
export type HookHandler = (
  event: string | undefined,
  stdin: string,
  options?: HookHandlerOptions,
) => Promise<HookVerdict | undefined>;

/**
 * The entry-script form of a {@link HookHandler}: argv's event token and stdin
 * feed it inside {@link runHookFailOpen}, so the stdin read races the same
 * watchdog the body does and every fault still writes `failOpen` (or nothing)
 * and exits 0. `reason` is the name a run that fails open is counted under. A run
 * that reaches the handler's answer is recorded when recording is on (see
 * ./recording.ts).
 */
export async function runHookEntry(
  handler: HookHandler,
  reason: HookFailOpenReason,
  failOpen?: HookOutput,
): Promise<never> {
  return runHookFailOpen(
    async () => {
      const event = readEventName();
      const stdin = await readStdin();
      const verdict = await handler(event, stdin);
      recordHookRun(event, stdin, verdict);
      return verdict;
    },
    reason,
    failOpen,
  );
}

/**
 * Base event metadata every hook can derive from its stdin payload: the session
 * id and the repo slug.
 *
 * The repo is resolved from the payload's own `cwd`. On the CLI that is the
 * workspace and the hook process's own cwd is an acceptable fallback. VS Code
 * documents the spawn's cwd as the home directory unless the hook entry
 * declares one, so falling back there could resolve a repo from `~` and stamp
 * every capture with whatever happens to live in the user's home. The recorded
 * VS Code 1.141 session sent `cwd` on every event and ran the hooks in the
 * workspace, but that host still gets no fallback, and a payload without `cwd`
 * yields metadata that simply carries no repo.
 *
 * The slug is read through `resolveRepoAttribution`, the memoised walk
 * `captureScopeKey` shares, so a payload cwd is walked once for both. `repo` is
 * exactly what `resolveRepo` returned here before.
 *
 * Returns undefined when nothing could be derived, so callers keep passing the
 * optional metadata through unchanged.
 */
export function baseMetadata(
  dialect: Dialect,
  input: Record<string, unknown>,
): EventMetadata | undefined {
  const metadata: EventMetadata = {};
  const sessionId = readSessionId(dialect, input);
  if (sessionId) metadata.sessionId = sessionId;
  const cwd = readCwd(dialect, input) ?? (dialect === 'cli' ? process.cwd() : undefined);
  const repo = cwd ? resolveRepoAttribution(cwd).repo : undefined;
  if (repo) metadata.repo = repo;
  return Object.keys(metadata).length > 0 ? metadata : undefined;
}

/**
 * The scope key of the checkout this event happened in: the canonical
 * `host/owner/repo` of its origin (else first) remote, or undefined.
 *
 * An event that names an ABSOLUTE path is keyed by the checkout that path is
 * in, and needs no payload cwd for it: the path names its own location. That
 * key never falls back to a cwd, so a path outside any checkout gets none.
 *
 * The walk starts at the named path ITSELF, not at its parent. The resolver
 * climbs by name and probes `<start>/.git` before it climbs, so one rule serves
 * every shape a path can have. A file has no `.git` of its own, so the walk
 * reaches the checkout its directory is in; a path that does not exist yet has
 * none either, and lands the same way. A directory that is a checkout's top
 * level, or a clone nested in another checkout, is found at the first probe,
 * which starting at the parent would skip: the nested clone would be keyed by
 * the checkout around it.
 *
 * The path is normalised first, because the walk climbs by name and a `..`
 * segment left in place would climb back into the checkout it left.
 * `callScopeKey` passes the target of a VS Code single-file write, and decides
 * which calls those are and what a writer without a readable target gets.
 *
 * Every other event is keyed STRICTER THAN `baseMetadata`, on purpose: only
 * from a cwd the PAYLOAD carries, on both dialects, and never from the hook
 * process's own.
 * - The slug's CLI fallback is a display guess, and a wrong one only mislabels
 *   a row. A scoped attachment's verdict is decided by the key, so it must come
 *   from the event itself.
 * - Under VS Code the process cwd is documented as the home directory when the
 *   hook entry declares none, though the recorded session ran hooks in the
 *   workspace.
 * - The session root is keyed from the same source: `sessionStart` declines a
 *   payload with no cwd rather than reading the process's, so its root's key
 *   comes only from a payload cwd too. A process-cwd fallback here could only
 *   produce a key no root on this host carries.
 *
 * A VS Code payload that does carry a cwd (every one did in the recording) is
 * keyed like a CLI one: the dialect is a payload format, not a host.
 *
 * TOTAL. A key that cannot be resolved is absent, never a throw that would
 * cost the capture. The key rides beside the event (`CaptureInput.scopeKey`),
 * never inside EventMetadata.
 */
export function captureScopeKey(
  dialect: Dialect,
  input: Record<string, unknown>,
  filePath?: string,
): string | undefined {
  try {
    if (filePath !== undefined && isAbsolute(filePath)) {
      return resolveRepoAttribution(normalize(filePath)).scopeKey;
    }
    const cwd = readCwd(dialect, input);
    return cwd === undefined ? undefined : resolveRepoAttribution(cwd).scopeKey;
  } catch {
    return undefined;
  }
}

/**
 * VS Code's single-file writers, which name the one file they write in a
 * `filePath` input. Doc-derived, like `VSCODE_SCANNABLE_FIELDS`: the fixture
 * README cites `filePath` for `create_file` and `replace_string_in_file`, and
 * records only `code` and `explanation` for `insert_edit_into_file`, the same
 * kind of tool. A wrong guess costs a key, never the capture (see
 * `callScopeKey`).
 *
 * `apply_patch` is not one. On either dialect it names its files inside the
 * patch body (its `input` field), which the hook does not parse. It is recorded
 * whole as a `code_change`, so it gets NO key (see `callScopeKey`).
 */
export const VSCODE_FILE_WRITERS: ReadonlySet<string> = new Set([
  'create_file',
  'replace_string_in_file',
  'insert_edit_into_file',
]);

/**
 * A `code_change` is durable content the agent authors, recorded with the
 * default persist. A command is text the host acts on, recorded at
 * `with-findings`: the tool hooks see every command, and `always` would copy
 * that whole stream into the store to trail the enforcement decisions that are
 * the point of the kind.
 *
 * Shared by preToolUse and postToolUse, so a call and its result resolve the
 * same kind and therefore the same `callScopeKey`.
 */
export function callKind(dialect: Dialect, toolName: string): 'code_change' | 'tool_use' {
  const writers =
    dialect === 'cli'
      ? ['apply_patch']
      : ['create_file', 'replace_string_in_file', 'insert_edit_into_file', 'apply_patch'];
  return writers.includes(toolName) ? 'code_change' : 'tool_use';
}

/**
 * The scope key of one tool call's captures. It rides beside the metadata
 * (`CaptureInput.scopeKey`), never inside it. `kind` is what the hook decided the
 * call records as.
 *
 * A `code_change` is durable content the agent authors, recorded whole, so it is
 * keyed only by what the hook can read of where it was written, and by nothing
 * otherwise:
 * - a VS Code single-file writer (`VSCODE_FILE_WRITERS`) is keyed by the file it
 *   writes and by nothing else, so a write into one checkout from a session whose
 *   cwd is another carries the key of the checkout it wrote. When `filePath` is
 *   missing or not absolute the call gets NO key rather than the cwd's: the
 *   field name is unconfirmed, and no key fails closed where the cwd's could
 *   name a checkout the file is not in. The path is not stamped as
 *   metadata.filePath, because that would change what these events carry on the
 *   wire;
 * - every other `code_change` gets NO key: an `apply_patch`, which names its
 *   files inside a patch body this hook does not read, and any tool added to the
 *   set of code_change tools without being taught here. The payload cwd's key
 *   would stamp a write into a personal checkout with an enrolled key, so the
 *   default is no key. Such content stays local on a scoped attachment (the
 *   gateway keeps a keyless capture local), a coverage gap rather than a leak.
 *
 * Every other call names no file this hook reads, and is keyed by the payload
 * cwd alone (see `captureScopeKey`).
 */
export function callScopeKey(
  kind: 'code_change' | 'tool_use',
  dialect: Dialect,
  input: Record<string, unknown>,
  call: ToolCall,
): string | undefined {
  if (kind !== 'code_change') return captureScopeKey(dialect, input);
  if (dialect !== 'vscode' || !VSCODE_FILE_WRITERS.has(call.name)) return undefined;
  const target = getString(call.args, 'filePath');
  return target !== undefined && isAbsolute(target)
    ? captureScopeKey(dialect, input, target)
    : undefined;
}
