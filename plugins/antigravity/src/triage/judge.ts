/**
 * The setup-wizard judge runner (Antigravity `agy` CLI).
 *
 * The FP/severity judgment is the one place the wizard feeds the model RAW
 * hits (rawMatch + surrounding context) — the locked rubric (the shared
 * @akasecurity/setup-wizard asset) requires raw to judge accurately.
 *
 * This host is still the weakest of the three for that, but for one reason now
 * rather than two. The Claude Code and Codex judges each run the model in a mode
 * that persists NO session file (`--ephemeral` on Codex), which is what keeps
 * the raw prompt out of the very store AKA's own backfill scans. Antigravity's
 * CLI documents no such mode, so the run persists and this file removes the
 * conversation after the fact.
 *
 * The prompt itself does NOT ride argv. `agy` documents a streaming stdin
 * input, which is the same shape the other two judges already use:
 *
 *   agy --input-format stream-json --output-format stream-json
 *
 * with one JSON object per line written to stdin,
 *
 *   {"event":"user","message":{"content":"<prompt>"}}
 *
 * and stdin closed to end the session. The two formats are paired on purpose
 * rather than by preference: the host documents that a streaming input paired
 * with a non-streaming output emits its single envelope only as the process
 * exits, so `stream-json` on both sides is the supported combination. The
 * consequence for this file is that the verdict arrives as ONE LINE of NDJSON —
 * the terminal `result` event — rather than as the whole of stdout. See
 * parseEnvelope.
 *
 * One consequence remains, and it is disclosed in the consent copy rather than
 * papered over, because it cannot be engineered away here: the run PERSISTS.
 * `agy` writes the judge conversation — raw hits and all — under
 * brain/<conversationId>/, a tree ../history/transcripts.ts sweeps, and in
 * conversations/<conversationId>.db beside it. This file therefore removes both
 * itself, in a finally. Removal is BEST EFFORT: a kill -9 between the write and
 * the cleanup leaves them on disk. A run says so on stderr when its conversation
 * could not be removed or was not found. Each prompt carries its own run marker:
 * when a run reported no conversation id, or one with nothing on disk, only a new
 * conversation that holds that marker is deleted.
 *
 * The verdict is read from the `result` event's `response` field; stderr is
 * captured and discarded, because run logging can echo raw content and must
 * never reach the parent command's stderr, which flows into the wizard
 * conversation.
 *
 * The subprocess inherits the host environment untouched — `agy` must resolve
 * on PATH and its auth must survive.
 */
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync, lstatSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { maskText } from '@akasecurity/plugin-sdk';
import { isBareCommandUnsupported, planBareCommand } from '@akasecurity/plugin-sdk/bare-command';
import type { TriageHit, TriageRecommendation } from '@akasecurity/schema';
import { parseRecommendation } from '@akasecurity/setup-wizard';

import {
  conversationDbDirs,
  conversationPaths,
  filesUnder,
  transcriptsDirs,
} from '../history/transcripts.ts';

const TRIAGE_DIR = dirname(fileURLToPath(import.meta.url));
// src/triage/judge.ts -> packages/setup-wizard/assets/triage-rubric.md
const DEFAULT_RUBRIC_PATH = join(
  TRIAGE_DIR,
  '..',
  '..',
  '..',
  '..',
  'packages',
  'setup-wizard',
  'assets',
  'triage-rubric.md',
);

// -------------------------------------------------------------------------
// Pure parse: stdout event stream -> final message -> verdict
// -------------------------------------------------------------------------

// What the terminal `result` event reports. Only two fields are load-bearing
// here: the final assistant message, and the id of the conversation the run
// created (which this module must then delete). Everything else the event
// carries (status, error, num_turns, usage) is ignored rather than modelled.
export interface JudgeEnvelope {
  response: string;
  conversationId?: string | undefined;
}

// A plain JSON object, or undefined for anything else. Array.isArray is
// load-bearing: `typeof [] === 'object'`, so an array would otherwise reach the
// field reads and be reported as a missing `response` rather than as the
// malformed shape it is.
function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  return value as Record<string, unknown>;
}

// Whether an id names a SINGLE DIRECTORY under the brain root and nothing else.
//
// This is the guard between a value `agy` printed and a recursive, forced
// delete: `conversationPaths` joins the id onto a folder, `join` NORMALIZES, and
// `cleanupConversation` removes the result with `{ recursive: true, force: true }`.
// So an id that walks upward is an unrecoverable delete outside the store —
// measured, `'../../..'` resolves to the user's HOME and `'../../../..'` to the
// filesystem root, and the `catch` around the remove reports the run as a
// success either way.
//
// Checked as a segment rather than with `basename(id) === id`, which looks
// equivalent and is not: `basename('..')` is `'..'` and `basename('.')` is
// `'.'`, so both pass it — deleting the whole Antigravity directory and the
// whole brain root respectively. And `basename` is platform-scoped, so on POSIX
// it returns `'..\\..'` unchanged while `win32.join` resolves that to a
// grandparent; this plugin runs on Windows, so a POSIX-only check is not enough.
//
// Rejecting is SAFE by construction: the id is DROPPED rather than returned on,
// so attribution falls through to the run marker, which only ever names a
// conversation holding this run's own prompt. The worst case of the guard is a
// transcript left on disk, against deleting the user's home without it.
//
// Enforced at the REMOVE and nowhere else, deliberately. Rejecting at adoption
// as well reads like defence in depth and is worse than one guard: both sites
// fall through to the same marker search, so neither changes anything the other does not,
// and a test cannot tell them apart — measured, deleting the adoption check left
// all 50 cases green because this one absorbed it. One guard, at the operation
// that does the damage, is the version that can be proven to fire.
function isConversationSegment(id: string): boolean {
  return (
    id !== '' &&
    id !== '.' &&
    id !== '..' &&
    !id.includes('/') &&
    !id.includes('\\') &&
    !id.includes(':') &&
    !id.includes('\0')
  );
}

// The `conversation_id` off an event or off its own payload object, or
// undefined when absent or empty. Whether it is USABLE as a path is decided at
// the remove (see isConversationSegment), not here. Both placements
// are read because both appear: `init` carries the id at the top level of the
// event, while `result` and `step_update` carry it inside the payload object
// named after the event.
function conversationIdOf(value: unknown): string | undefined {
  const record = asRecord(value);
  if (record === undefined) return undefined;
  const id = record.conversation_id;
  return typeof id === 'string' && id !== '' ? id : undefined;
}

// What one walk of the event stream found. Split from the validation below on
// purpose, and the split is load-bearing rather than tidy: the conversation id
// is what `cleanupConversation` needs to delete the raw-bearing judge
// transcript, and it is present in stdout even when the stream is too malformed
// to yield a verdict. Validating first discards it on every throwing path,
// which left a conversation on disk whose id had been sitting in stdout the
// whole time.
interface EventScan {
  empty: boolean;
  sawJson: boolean;
  sawObject: boolean;
  sawResultEvent: boolean;
  sawResultObject: boolean;
  result: Record<string, unknown> | undefined;
  conversationId: string | undefined;
}

// JSON.parse, or undefined for anything that does not parse.
function safeParse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

// Walk the NDJSON event stream. NEVER throws — every malformation is recorded
// as a flag for `envelopeFrom` to rule on, so the caller can take the
// conversation id first and fail second.
//
// `--output-format stream-json` is NDJSON: one typed event per line — a single
// `init`, then a `step_update` per step, then one terminal `result` per turn.
// So this walks the lines rather than parsing stdout whole.
//
// A line that is not JSON is skipped rather than fatal. The verdict rides one
// specific event, and failing the whole stream over a stray line would turn a
// cosmetic upstream change into an unreadable verdict — while a stream that
// carried NO parseable event still fails loud, in `envelopeFrom`.
function scanEventStream(stdout: string): EventScan {
  const scan: EventScan = {
    empty: stdout.trim() === '',
    sawJson: false,
    sawObject: false,
    sawResultEvent: false,
    sawResultObject: false,
    result: undefined,
    conversationId: undefined,
  };

  for (const line of stdout.split('\n')) {
    if (line.trim() === '') continue;
    const parsed = safeParse(line);
    if (parsed === undefined) continue;
    scan.sawJson = true;
    const event = asRecord(parsed);
    if (event === undefined) continue;
    scan.sawObject = true;

    // The id is only ever ADOPTED, never cleared, and it is read off ANY event
    // rather than only the terminal one. A streaming session is a single
    // continuous conversation, so an id seen on any event stays valid for
    // cleanup — while a later event carrying none must not take it away, or the
    // transcript it names is the one left behind. The payload object is named
    // after its own event (`init.conversation_id`, `result.conversation_id`),
    // so the key is derived rather than enumerated.
    const payloadKey = typeof event.event === 'string' ? event.event : '';
    scan.conversationId ??= conversationIdOf(event) ?? conversationIdOf(event[payloadKey]);

    if (event.event === 'result') {
      scan.sawResultEvent = true;
      const payload = asRecord(event.result);
      if (payload !== undefined) scan.sawResultObject = true;
      // The LAST USABLE result event wins, and USABLE means it carries a
      // response — not merely that it is an object. A second result event with
      // no `response` (`{"status":"error"}`, say) must not displace a verdict
      // that was already read: doing so throws away a perfectly readable answer
      // and fails the whole history chunk.
      if (payload !== undefined && typeof payload.response === 'string') {
        scan.result = payload;
        // ...and the id follows the payload. `??=` above adopts the first id
        // seen, which is right for `init` and `step_update`; but when a result
        // event supplies the verdict being used, ITS conversation is the one
        // that produced it and the one to clean up. Never cleared — an event
        // carrying no id leaves whatever was already adopted in place.
        scan.conversationId =
          conversationIdOf(event) ?? conversationIdOf(event.result) ?? scan.conversationId;
      }
    }
  }

  // The pre-streaming shape, kept readable as a safety net: a single
  // whole-stdout envelope carrying `response` at the top level, which is what
  // `--output-format json` printed and what this module read until the prompt
  // moved to stdin. Line-by-line parsing cannot read it — a pretty-printed one
  // fails every line, and a single-line one parses to an event with no
  // `event` key — so without this a host that answered in the old shape would
  // be reported as malformed output.
  //
  // Reached only when no `result` event was found, so it can never override a
  // stream that parsed: it widens what is readable and narrows nothing.
  if (!scan.sawResultEvent) {
    const whole = asRecord(safeParse(stdout));
    if (whole !== undefined && typeof whole.response === 'string') {
      scan.sawJson = true;
      scan.sawObject = true;
      scan.sawResultEvent = true;
      scan.sawResultObject = true;
      scan.result = whole;
      scan.conversationId ??= conversationIdOf(whole);
    }
  }

  return scan;
}

// Rule on a scan. Every failure reports only raw-free metadata, never the
// content: stdout can carry a raw hit the model failed to strip, and these
// errors propagate to the parent command's stderr, outside the judge
// subprocess.
function envelopeFrom(scan: EventScan): JudgeEnvelope {
  if (scan.empty) throw new Error('agy judge produced no output');
  if (!scan.sawJson) throw new Error('agy judge output was not valid JSON');
  if (!scan.sawObject) throw new Error('agy judge output was not a JSON object');
  if (!scan.sawResultEvent) throw new Error('agy judge output carried no result event');
  if (!scan.sawResultObject) {
    throw new Error('agy judge result event carried no result object');
  }
  // Reached when every result event carried an object that had no `response`.
  // Split from the check above so each failure still names what was actually
  // wrong: a payload that is not an object, versus one that is and says nothing.
  if (scan.result === undefined) {
    throw new Error('agy judge output carried no response string');
  }
  const response = scan.result.response;
  if (typeof response !== 'string') {
    throw new Error('agy judge output carried no response string');
  }
  return { response, conversationId: scan.conversationId };
}

// Pull the verdict-bearing event out of stdout. The scan-then-rule pair as one
// call, for callers that have nothing to do with a conversation id.
export function parseEnvelope(stdout: string): JudgeEnvelope {
  return envelopeFrom(scanEventStream(stdout));
}

// Extract + validate the fenced TriageRecommendation from the model's final
// message via the shared parser. An empty or unparseable message is a hard
// failure, never a silent pass — the caller must not act on a verdict we could
// not read. Raw-free for the same reason as parseEnvelope.
export function parseVerdict(lastMessage: string): TriageRecommendation {
  if (lastMessage.trim() === '') {
    throw new Error('agy judge returned an empty response');
  }
  try {
    return parseRecommendation(lastMessage);
  } catch {
    throw new Error('agy judge returned an unparseable TriageRecommendation');
  }
}

// -------------------------------------------------------------------------
// Subprocess env + spawn
// -------------------------------------------------------------------------

// Env for the judge subprocess: the host environment, inherited untouched.
// `agy` must resolve on PATH and its auth must survive. Unlike the Codex
// judge, no env var or flag suppresses session persistence on this host — the
// conversation is removed after the fact instead (see cleanupConversation).
export function judgeEnv(): NodeJS.ProcessEnv {
  return { ...process.env };
}

// Real subprocess spawn used in production wiring. Kept separate from runJudge
// so unit tests inject a fake and NEVER hit a live model. Returns stdout, which
// carries the NDJSON event stream the verdict is read from. stderr is captured
// (not inherited) because `agy`'s run logging can echo raw content, and
// execFileSync's default would write it straight through to the parent's stderr
// — which flows into the wizard conversation this judge exists to keep raw
// content out of.
//
// The prompt rides `stdin`, exactly as it does in the Claude Code and Codex
// judges. That is what makes this argv fixed flags and nothing else, so it
// crosses cmd.exe intact and a Windows `agy.cmd` shim is reachable like any
// other host's. It also keeps the raw hits out of `ps` and out of any failed
// command line an error message echoes, and off the OS's ARG_MAX entirely.
//
// planBareCommand owns the Windows half. A bare `agy` is invisible to libuv's
// own executable search (which tries `.com` and `.exe` and stops), so a
// shell-free spawn fails with a bare ENOENT wherever the CLI is installed as a
// batch shim; reaching such a shim needs cmd.exe, under a cwd anchored at the
// user's home so a stray `agy.cmd` in the working directory cannot win. When
// `agy` resolves to a real executable the planner skips cmd.exe entirely and
// spawns it by absolute path with no shell.
//
// `timeout` MEANS SOMETHING WEAKER ON THE SHELL PATH, and the difference is not
// cosmetic. Node applies it to the process it started, so where `plan.options`
// carries `shell: true` the process killed at 180s is `cmd.exe` — `agy` is a
// grandchild and survives it. It also still holds the inherited stdout handle,
// so the synchronous read here waits for that pipe to close rather than for the
// kill, and can outlast the timeout it looks bounded by.
//
// That gap used to be unreachable for THIS judge and is not any more, which is a
// direct consequence of moving the prompt to stdin. While the prompt rode argv
// the planner refused the shell path outright, so only the direct-executable
// branch could ever run a judge and the timeout always bounded the real process.
// It now runs on the most common Windows install shape (`npm i -g` writes
// `agy.cmd`), so on that shape a stalled model call is NOT reliably bounded by
// the 180s: the wizard step can block past it rather than failing with the
// raw-free metadata below.
//
// Still not repaired here, and deliberately not: `plugins/claude-code` and
// `plugins/codex` spawn through the same planner with the same 180s and carry
// the identical gap, so the fix belongs in the shared spawn planner rather than
// in one host's judge. Tracked separately. Written down so the next reader does
// not read the direct-executable path as a mitigation — it is only a mitigation
// where it is the path actually taken.
export function spawnAgy(argv: readonly string[], env: NodeJS.ProcessEnv, stdin: string): string {
  const plan = planBareCommand('agy', argv, { env });
  return execFileSync(plan.file, [...plan.args], {
    env,
    input: stdin,
    encoding: 'utf8',
    timeout: 180_000,
    maxBuffer: 32 * 1024 * 1024,
    stdio: ['pipe', 'pipe', 'pipe'],
    ...plan.options,
  });
}

// Raw-free description of a spawn failure. The prompt rides stdin now, so an
// execFileSync error's `.message` (which echoes the command line) no longer
// carries the hits — but its captured `.stdout` and `.stderr` still can, since
// both are the model's own output and `agy`'s run logging echoes prompt content.
// None of that may cross back to the parent command, so we surface ONLY
// non-content metadata (exit status / signal / node error code), never
// `.message`, `.stdout`, or `.stderr`.
function spawnFailureMeta(err: unknown): string {
  // planBareCommand's refusal is the one failure here that carries an
  // explanation worth reading, and it is raw-free by construction — it names an
  // argv index and a character class, never a value. Everything below is exit
  // metadata, which is all any other failure may contribute.
  if (isBareCommandUnsupported(err)) return err.reason;
  const e = err as { status?: number | null; signal?: string | null; code?: string };
  const parts: string[] = [];
  if (typeof e.status === 'number') parts.push(`exit ${String(e.status)}`);
  if (typeof e.signal === 'string' && e.signal) parts.push(`signal ${e.signal}`);
  if (typeof e.code === 'string' && e.code) parts.push(e.code);
  return parts.length > 0 ? parts.join(', ') : 'unknown error';
}

// -------------------------------------------------------------------------
// Judge-conversation cleanup
// -------------------------------------------------------------------------

// The conversation ids present right now, under a brain root or as a database.
// An unreadable or absent folder adds nothing: the caller only uses this to
// narrow where it looks for the run marker.
export function brainConversationIds(home?: string): ReadonlySet<string> {
  const ids = new Set<string>();
  for (const root of transcriptsDirs(home)) {
    try {
      for (const entry of readdirSync(root, { withFileTypes: true })) {
        if (entry.isDirectory()) ids.add(entry.name);
      }
    } catch {
      // an absent root is the usual case for one of the two
    }
  }
  for (const dir of conversationDbDirs(home)) {
    try {
      for (const name of readdirSync(dir)) {
        const id = /^(.+)\.db(?:-wal|-shm)?$/.exec(name)?.[1];
        if (id !== undefined) ids.add(id);
      }
    } catch {
      // as above
    }
  }
  return ids;
}

// Whether anything stored for this conversation contains the run marker.
function holdsMarker(conversationId: string, marker: string, home?: string): boolean {
  return conversationPaths(conversationId, home).some((path) => {
    try {
      const files = lstatSync(path).isDirectory() ? filesUnder(path) : [path];
      return files.some((file) => lstatSync(file).isFile() && readFileSync(file).includes(marker));
    } catch {
      return false; // absent or unreadable proves nothing
    }
  });
}

// 'left' means something was found for the run's conversation and at least part
// of it is still there; 'not-found' means there was nothing to remove.
export type CleanupOutcome = 'removed' | 'left' | 'not-found';

// Remove the conversation this judge run created.
//
// Attribution is deliberately conservative, because the cost of the two errors
// is not symmetric: deleting a conversation the USER started is unrecoverable
// data loss, while leaving a judge conversation behind merely re-surfaces the
// user's own already-known secrets on the next scan. So:
//   - if the run reported its conversation_id and something is stored under it,
//     remove exactly that one;
//   - otherwise remove only a newly-appeared conversation that holds the run's
//     marker. Being the one that appeared proves nothing: the user can start a
//     session while the judge runs, or instead of a judge that never started.
// Anything else is left on disk on purpose.
//
// `kept` comes with 'left' only: the id of a conversation that is still there,
// which is not the reported one when the marker is what found it.
export function cleanupConversation(
  conversationId: string | undefined,
  before: ReadonlySet<string>,
  home?: string,
  marker?: string,
): { outcome: CleanupOutcome; kept?: string } {
  const storedPaths = (id: string): string[] =>
    conversationPaths(id, home).filter((path) => existsSync(path));
  // The same segment rule at the site that performs the delete, because this
  // function is exported and its `conversationId` argument is a caller's to
  // choose. An unusable id is DROPPED rather than returned on, so attribution
  // still falls through to the marker below — the two guards therefore differ in
  // observable behaviour and neither can stand in for the other.
  let targets =
    conversationId !== undefined && isConversationSegment(conversationId) ? [conversationId] : [];
  if (!targets.some((id) => storedPaths(id).length > 0) && marker !== undefined) {
    targets = [...brainConversationIds(home)].filter(
      (id) => !before.has(id) && isConversationSegment(id) && holdsMarker(id, marker, home),
    );
  }
  const found = targets.flatMap(storedPaths);
  for (const path of found) {
    try {
      rmSync(path, { recursive: true, force: true });
    } catch {
      // Best effort by contract. A throw here would REPLACE whatever the try
      // block is throwing — the raw-free spawn/parse failure the caller has to
      // act on — with an fs error about a path the user can delete themselves.
    }
  }
  if (found.length === 0) return { outcome: 'not-found' };
  const kept = targets.find((id) => storedPaths(id).length > 0);
  return kept === undefined ? { outcome: 'removed' } : { outcome: 'left', kept };
}

// The line for a cleanup that did not remove the run's conversation. Raw-free:
// fixed text, plus the id only when it is a plain folder name. The setup skill
// quotes the start of both lines (skills/setup/references/calibrate.md).
export function cleanupNotice(
  outcome: Exclude<CleanupOutcome, 'removed'>,
  conversationId: string | undefined,
): string {
  const which =
    conversationId !== undefined && isConversationSegment(conversationId)
      ? ` ${conversationId}`
      : '';
  if (outcome === 'left') {
    return (
      `AKA could not delete the conversation${which} of its judge run. It can hold the raw ` +
      'values: delete it yourself from the brain/ and conversations/ folders under ' +
      '~/.gemini/antigravity-cli/ (or ~/.gemini/antigravity/).\n'
    );
  }
  return (
    `AKA found no saved conversation${which} of its judge run under ~/.gemini/antigravity-cli/ ` +
    'or ~/.gemini/antigravity/. If it was saved in another folder, or in a form AKA does not ' +
    'recognize, it can hold the raw values: delete it yourself.\n'
  );
}

// -------------------------------------------------------------------------
// runJudge
// -------------------------------------------------------------------------

export interface JudgeDeps {
  // Injected spawn seam: receives the argv AFTER `agy`, the subprocess env, and
  // the prompt (fed on stdin, not argv — see spawnAgy), and returns the child's
  // stdout. Tests inject a fake that returns a canned NDJSON event stream so no
  // real `agy` runs.
  spawn: (argv: readonly string[], env: NodeJS.ProcessEnv, stdin: string) => string;
  // Override the rubric source (defaults to the shared package asset); injectable so
  // tests need not read the real file.
  loadRubric?: () => string;
  // Override the OS home root when locating the brain store for cleanup.
  // Supplied only by tests/harnesses; no production call site passes it.
  home?: string;
  // Where the line of cleanupNotice goes; stderr when not given.
  warn?: (message: string) => void;
}

// The minimized egress projection: what actually crosses to the model. The
// finding's own rawMatch must cross (the rubric judges the value), and the
// context window crosses only after re-masking, so any OTHER detectable secret
// in the window never leaves raw. filePath, valueFingerprint, and keyVersion
// are dropped before egress — a new TriageHit field is not disclosed to the
// model unless this projection and the consent copy are updated together.
// maskText is fail-secure: a masking fault over-redacts, never leaks.
// The spread is load-bearing: it drops the fields from a COPY, never off the
// source hit — the surfaced-secrets writeback still reads filePath off the
// original in-memory hits, so mutating in place here would break that path.
export function toJudgePayload(
  hit: TriageHit,
): Omit<TriageHit, 'filePath' | 'valueFingerprint' | 'keyVersion'> {
  const payload: TriageHit = { ...hit, context: maskText(hit.context) };
  delete payload.filePath;
  delete payload.valueFingerprint;
  delete payload.keyVersion;
  return payload;
}

// Build the judge prompt (rubric + raw hits as JSONL), feed it to `agy` on
// stdin as a streaming `user` event, and return the parsed verdict — then
// delete the conversation the run left behind, whatever the outcome.
export function runJudge(hits: readonly TriageHit[], deps: JudgeDeps): TriageRecommendation {
  // No live-spawn fallback: a caller that forgot the seam must fail as the
  // programming error it is rather than be quietly routed to the real `agy`.
  // First statement in the function, so it throws before the rubric is read
  // and before any hit is projected — no raw is assembled for a call that
  // cannot proceed.
  if (typeof deps.spawn !== 'function') {
    throw new TypeError('runJudge requires deps.spawn — there is no live-spawn fallback');
  }

  const rubric = deps.loadRubric?.() ?? readFileSync(DEFAULT_RUBRIC_PATH, 'utf8');
  const hitsJsonl = hits.map((h) => JSON.stringify(toJudgePayload(h))).join('\n');
  // Unique to this run: it is how cleanup knows its own conversation.
  const marker = `aka-judge-run-${randomUUID()}`;
  const fullPrompt = `${marker}\n\n${rubric}\n\n## Hits\n\n\`\`\`\n${hitsJsonl}\n\`\`\`\n`;

  // Fixed flags and nothing else — every raw-bearing byte rides stdin. That is
  // what lets this argv cross cmd.exe intact. The two `stream-json` formats are
  // paired because the host documents that pairing: a streaming input against a
  // non-streaming output emits its one envelope only as the process exits.
  const argv = ['--input-format', 'stream-json', '--output-format', 'stream-json'] as const;

  // One NDJSON `user` event, then EOF. JSON.stringify escapes the prompt's own
  // line breaks into `\n` INSIDE the JSON string, so a multi-line prompt is
  // still exactly one line on the wire — which is what NDJSON requires, and what
  // a Windows command line could never have carried. Closing stdin is what ends
  // the session; execFileSync's `input` closes it after the write.
  const stdin = `${JSON.stringify({ event: 'user', message: { content: fullPrompt } })}\n`;

  // Snapshotted BEFORE the spawn, so a run that dies without printing its
  // conversation_id, or prints one with nothing under it, can still be
  // attributed: by the run marker, among the conversations that are new.
  const before = brainConversationIds(deps.home);
  let conversationId: string | undefined;
  let ran = false;
  try {
    let stdout: string;
    try {
      stdout = deps.spawn(argv, judgeEnv(), stdin);
    } catch (err) {
      // ATTRIBUTE FIRST applies to the FAILING path too, and this is the branch
      // above the split rather than below it. A run that printed its `init` line
      // and then died has already created the conversation on disk, and the id
      // is sitting in the error's captured stdout — so read it, or the raw-
      // bearing transcript survives whenever the marker search cannot find it.
      //
      // Only `conversation_id` is taken. The captured stdout itself is model
      // output and can echo raw hits, so it never reaches the thrown error, and
      // `scanEventStream` cannot throw.
      const captured = (err as { stdout?: unknown }).stdout;
      if (typeof captured === 'string') {
        conversationId = scanEventStream(captured).conversationId;
      }
      // Deliberately NOT chaining `err` as `cause`: the error's captured stdout
      // and stderr carry the model's own output, which can echo raw hits.
      // Attaching it would re-expose exactly what this throw exists to strip.
      // Only raw-free metadata is surfaced.
      // eslint-disable-next-line preserve-caught-error -- caught error carries raw model output; see above
      throw new Error(`agy judge subprocess failed (${spawnFailureMeta(err)})`);
    }
    // ATTRIBUTE FIRST, RULE SECOND. The scan cannot throw, so the conversation
    // id is taken before anything can reject the stream — and the id is what the
    // `finally` needs to delete a transcript full of raw hits. Folding these two
    // back into one `parseEnvelope(stdout)` call re-opens the leak: every
    // malformed-stream throw would again skip the assignment, and cleanup would
    // fall to the marker search, which finds only a new conversation whose files
    // show the run marker as plain text.
    ran = true;
    const scan = scanEventStream(stdout);
    conversationId = scan.conversationId;
    return parseVerdict(envelopeFrom(scan).response);
  } finally {
    const { outcome, kept } = cleanupConversation(conversationId, before, deps.home, marker);
    // A run that answered or named its conversation saved one somewhere, so not
    // finding it is worth a line. A failed run that did neither may never have
    // started one, and a conversation that appeared meanwhile without the run's
    // marker is not its own. Such a run also prints nothing when a new
    // conversation cannot be read for the marker as plain text: that is
    // intended, since nothing ties the conversation to this run.
    const started = ran || conversationId !== undefined;
    if (outcome === 'left' || (outcome === 'not-found' && started)) {
      const warn = deps.warn ?? ((message: string) => process.stderr.write(message));
      try {
        warn(cleanupNotice(outcome, kept ?? conversationId));
      } catch {
        // A throw here would replace the verdict, or the error the try block is
        // throwing, with a fault of the warning.
      }
    }
  }
}
