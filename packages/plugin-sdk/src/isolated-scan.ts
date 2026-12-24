import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';

import type { MatchResult, RuleTimingVerdict, ScanContext } from '@akasecurity/detections';
import type { Rule } from '@akasecurity/schema';

import type {
  MaskScanJob,
  ProbeJob,
  ScanJob,
  ScanWorkerData,
  ScanWorkerMessage,
} from './isolated-scan-protocol.ts';
import { otherThreadsWorkMs } from './work-clock.ts';

/**
 * The parent side of the isolated scan: a pooled worker thread plus a wall-clock
 * deadline, so work that never returns is killed instead of eating the hook's
 * whole budget.
 *
 * Three things run out here, and each is an unbounded call on an untrusted pattern:
 *
 *   - `probe` — the timing battery for ONE rule. The battery decides whether a
 *     pulled rule is safe by driving its pattern into backtracking, so running
 *     it is itself a way to hang on the rule. Measuring in-process would leave
 *     the pre-flight as the unbounded call the scan bound exists to remove.
 *   - `scan` — the ruleset against one field.
 *   - `scanForMasking` — the ruleset against one text, scanned for masking.
 *
 * `worker.terminate()` reaches V8's execution terminator, which interrupts a
 * running regex. Nothing on the calling thread can, which is why any call
 * alone has no upper bound at all.
 *
 * No `SharedArrayBuffer` and no `Atomics.wait`. Every caller on the capture path
 * is already async (`runtime.evaluate`), so the deadline can be an ordinary
 * timer and the parent's event loop stays live while the worker runs. That is
 * what makes the failure paths reportable: a worker that dies before it answers
 * delivers an `'error'` event, so a crash is reported as a crash. A parent
 * parked in `Atomics.wait` could not receive that event — its handler would be
 * queued behind a loop that is not running — and would report the crash as a
 * timeout after waiting out the entire budget.
 *
 * What it costs, measured on an arm64 Mac against the bundled rules (101 then) plus a
 * pulled pack, and paid ONLY on a machine that has a pulled/custom regex rule at
 * all (see `guarded-scan.ts` — otherwise no worker is started):
 *
 *   - Worker start: 14.5 ms from the bundled `scan-worker.js`, 39 ms in the repo
 *     where Node strips the types first. Once per process, and charged to no
 *     deadline — the worker announces itself with `ready` first.
 *   - A 2 KB prompt: 0.193 ms p50 / 0.379 ms p99 through the worker, against
 *     0.173 ms in-process — about 0.02 ms of message round trip per field.
 *   - A 1 MB field (the per-leaf cap): 26.3 ms against 26.0 ms in-process; the
 *     structured clone of the text is ~0.3 ms, not a multiple of the scan.
 *   - Scaling in the pulled ruleset is the SAME as in-process, because an
 *     ordinary scan makes ONE `scan()` call over the whole ruleset. Measured on
 *     a 2 KB field at 1 / 50 / 200 pulled rules, the isolated:in-process ratio
 *     is 1.10 / 1.12 / 1.10 — flat. Keep it that way: the attribution pass walks
 *     the unverified rules one at a time, and it belongs to the retry of a scan
 *     that already timed out, never to a scan that works.
 *   - The pre-flight, when a rule's verdict is not cached: 12.3 ms for the first
 *     rule (nearly all of it the worker start) and 0.31 ms/rule amortized over
 *     50. It runs once per rule ever, and a machine whose verdicts are all
 *     cached — the steady state — starts no worker for it at all.
 *
 *     That per-rule figure PREDATES the corroborating clock and is now an
 *     understatement. `checkRuleTiming` reads a second clock either side of
 *     every probe, which is what lets a wall breach be told apart from a stall
 *     before anything is written to the verdict cache. Measured apples to apples
 *     over the bundled rules (101 then), the battery walk goes from 0.1055 ms/rule to
 *     0.1773 ms/rule — about 68% — so read the number above as the floor rather
 *     than the cost. It is still paid once per rule ever and still bounded by
 *     the pre-flight's own pass budget, which is what makes it affordable.
 */

// The hard bound on one isolated scan. Sized against the hook's 10s harness
// timeout, not against a typical scan: a 1MB field (the per-leaf cap) targets
// ~500ms across the full ruleset, so this leaves ~4x headroom for a slow machine
// while still leaving the hook most of its budget to recover, warn and persist a
// quarantine after a hang.
export const ISOLATED_SCAN_BUDGET_MS = 2_000;

// The hard bound on measuring ONE rule against the timing battery. The battery's
// own per-probe budget is 100ms and it stops at the first probe that blows it,
// so a rule that returns at all is done in well under a second — the 90 bundled
// regex rules measure 0.2ms mean and 2.1ms worst for a whole battery on an arm64
// Mac, ~100x under this even at the Windows runner's 4-5x backtracking penalty.
// Only a pattern that never returns reaches this deadline, or a worker that the
// machine did not run; the work reading on the outcome tells the two apart.
export const ISOLATED_PROBE_BUDGET_MS = 1_000;

// How long the worker has to load its module and announce itself. Charged
// separately from a job's budget so a cold or contended machine — a Windows
// runner whose antivirus is reading a freshly written script, say — is reported
// as a slow start rather than misread as a rule that hung.
export const ISOLATED_START_BUDGET_MS = 5_000;

// How long the rule that was running at the deadline must have been running
// before the hang is pinned on it. A rule the worker had only just started is
// not evidence of anything — the budget may simply have run out around it —
// and the verdict this feeds is persistent, so it errs toward naming nobody.
const ATTRIBUTION_MIN_RULE_MS = 500;

// …and how much of the whole job that rule must account for. A fixed floor
// alone answers "was it running long enough to matter", never "was it the
// reason" — a machine that freezes mid-rule clears any floor you pick, and the
// verdict this feeds is persistent and never re-measured. A rule that genuinely
// cannot return is entered early and holds the thread until it is killed, so
// its residency approaches the whole elapsed job; a rule that was merely
// resident when a stall hit does not. The ratio is scale-free — it needs no
// retuning when the budget moves — which is the same reasoning
// `CATASTROPHIC_RATIO` uses in the probe battery.
const ATTRIBUTION_MIN_SHARE = 0.5;

/** The two ways a job ends without an answer. Shared by both job kinds. */
export type IsolatedFailure =
  // The deadline fired and the worker was terminated — or the caller's own
  // `deadlineAt` ran out first, possibly before any worker started (see
  // IsolatedScanJobOptions). `culpritIndex` indexes
  // `ScanWorkerData.unverified`, and is set only on an attributing scan that
  // was inside a single rule long enough to blame it. A probe never sets it:
  // the rule under measurement is the culprit and the caller already knows it.
  //
  // `workMs` is set on a probe only: the CPU used beside the calling thread while
  // the probe ran (see `otherThreadsWorkMs`), or undefined where Node cannot say.
  // `othersMs` is set with it: an estimate, not an upper limit, of what the other scan
  // workers of this process added to `workMs`.
  | {
      status: 'timeout';
      culpritIndex: number | undefined;
      elapsedMs: number;
      workMs?: number | undefined;
      othersMs?: number | undefined;
    }
  // No verdict: the worker could not be started, died, or the job threw inside
  // it. Callers must NOT read this as "nothing was found".
  | { status: 'unavailable'; reason: string };

export type IsolatedScanOutcome = { status: 'ok'; findings: MatchResult[] } | IsolatedFailure;

/**
 * A mask job's outcome. `redactions` is every span to redact and `findings`
 * the whole matches among them, as `scanForMasking` returns them. A text the
 * scan could not cover whole answers `unavailable`.
 */
export type IsolatedMaskOutcome =
  { status: 'ok'; redactions: MatchResult[]; findings: MatchResult[] } | IsolatedFailure;

export type IsolatedProbeOutcome =
  | { status: 'ok'; verdict: RuleTimingVerdict; worstMs: number; corroboratedMs: number }
  | IsolatedFailure;

export interface IsolatedScanOptions {
  budgetMs?: number | undefined;
  probeBudgetMs?: number | undefined;
  startBudgetMs?: number | undefined;
  minAttributionMs?: number | undefined;
  // Overridden by tests to point at a worker that misbehaves on purpose.
  workerUrl?: URL | undefined;
  /**
   * Called with the thread id of each worker this scanner constructs, as it is
   * constructed.
   *
   * How many threads a path builds is the property the isolation suites are
   * actually about — two to recover from a hang and then name it, one for the
   * pre-flight, none at all when nothing needs bounding — and without this it is
   * observable only as elapsed time. An elapsed ceiling loose enough to survive
   * a cold worker start on a contended runner is loose enough to swallow a whole
   * extra cycle, so the number that would catch a regression cannot be asserted
   * that way.
   *
   * The id rather than a bare tick: ids are unique within a process and are
   * never reused, so a caller counting them measures threads rather than calls.
   */
  onWorkerStart?: ((threadId: number) => void) | undefined;
}

/**
 * `IsolatedScanOptions` with every key REQUIRED to be present — each may still
 * be `undefined`, which is how a caller says "take the SDK's default".
 *
 * This is the type a caller ANNOTATES its pass-through object with when it
 * re-exposes isolation to callers of its own. Building that object by listing
 * keys is the natural thing to write and it fails silently in one direction
 * only: every field here is optional, so a field added to `IsolatedScanOptions`
 * and not added to the pass-through is dropped by construction, with nothing to
 * notice it — not typecheck, not lint, not a test. That is not hypothetical.
 * `onWorkerStart` was added here and `packages/local-ops/src/guarded-scan.ts`
 * went on typechecking and testing green while never forwarding it, and the
 * dashboard's folder scan — the caller with no harness timeout at all — reached
 * the SDK default with no way to say otherwise.
 *
 * Removing the optionality is what converts that silence into a compile error:
 * a pass-through annotated with this type must name every key, so the next
 * field added above fails the build at each forwarding site until someone
 * decides whether to expose it. Deciding NOT to is spelled `field: undefined`,
 * which reads as the deliberate choice it is rather than as an omission.
 *
 * The keys are mapped from `Required<IsolatedScanOptions>` and the values from
 * `IsolatedScanOptions`, and BOTH halves of that are load-bearing. The first is
 * what makes every key required; the second is what leaves `undefined` in each
 * value type, so "take the default" is still expressible.
 *
 * Two shorter spellings look equivalent and are not. Neither was reasoned about
 * — both were compiled under `exactOptionalPropertyTypes` on and off, which is
 * what separated them:
 *
 *   - `[K in keyof IsolatedScanOptions]-?: …` requires every key, but `-?` does
 *     not only remove the optionality: with the flag OFF it strips `undefined`
 *     from the value type as well, so each field narrows to a bare `URL` /
 *     `number` and every deliberate `field: undefined` becomes an error.
 *     Restating `| undefined` in the value does not rescue it — the modifier is
 *     applied after the value type is computed and takes that away too. This is
 *     not a theoretical setting: `tsconfig.base.json` turns the flag on and
 *     `web-ui/tsconfig.json` turns it off while still compiling `local-ops`
 *     source, so the form typechecks in one package and fails in the other.
 *   - `[K in keyof IsolatedScanOptions as K]: …` survives both settings and is
 *     WORSE than useless: the `as` clause leaves the properties optional, so an
 *     omitted key is accepted in silence. It compiles, it reads like a guard,
 *     and it enforces exactly nothing — the defect this type exists to remove,
 *     wearing the fix's clothes.
 */
export type CompleteIsolatedScanOptions = {
  [K in keyof Required<IsolatedScanOptions>]: IsolatedScanOptions[K];
};

/** Per-job settings for {@link IsolatedScanner.scan}. */
export interface IsolatedScanJobOptions {
  /**
   * Walk the unverified rules one at a time first so a hang can be named. It
   * costs a whole extra pass, so only a retry of a scan that already timed out
   * asks for it.
   */
  attribute?: boolean | undefined;
  /** This job's scan budget, in place of the scanner's `budgetMs`. */
  budgetMs?: number | undefined;
  /** How long this job waits for a worker to start, in place of the scanner's `startBudgetMs`. */
  startBudgetMs?: number | undefined;
  /**
   * A `performance.now()` instant this job must not outlive, for a caller whose
   * own time is running out. Both the wait for a worker to start and the scan's
   * budget are clipped to it, and a job still unanswered at the instant ends as
   * a `timeout` — including one whose worker had not started yet, since what
   * ran out was the caller's time rather than the start budget. A job that
   * reaches the front of the queue with the instant already passed ends the
   * same way without starting a thread.
   *
   * This is the one place startup IS charged to a deadline, and only because
   * the caller asked: a job carrying it answers to a host timeout, not to the
   * quarantine, so misreading a slow start costs one answer and never a rule.
   */
  deadlineAt?: number | undefined;
}

export interface IsolatedScanner {
  /** Scan one field under the deadline. */
  scan(
    text: string,
    context?: ScanContext,
    opts?: IsolatedScanJobOptions,
  ): Promise<IsolatedScanOutcome>;
  /** Scan one text for masking under the deadline; see {@link IsolatedMaskOutcome}. */
  scanForMasking(text: string, opts?: IsolatedScanJobOptions): Promise<IsolatedMaskOutcome>;
  /** Measure one rule against the adversarial timing battery, under the deadline. */
  probe(rule: Rule): Promise<IsolatedProbeOutcome>;
  close(): Promise<void>;
}

/**
 * Builds an {@link IsolatedScanner} over a ruleset, with the same contract as
 * {@link createIsolatedScanner}: a failure is reported as an outcome, never
 * thrown, and `unavailable` means no answer rather than nothing found.
 */
export type IsolatedScannerFactory = (
  data: ScanWorkerData,
  opts?: IsolatedScanOptions,
) => IsolatedScanner;

/**
 * Builds a scanner through `factory` and holds it to the factory's contract. A
 * throw from the factory becomes a scanner that answers every scan and probe
 * `unavailable` with the thrown message. A scan or probe that throws, rejects,
 * or resolves without an outcome answers `unavailable` too, and a `close()`
 * that throws or rejects is dropped. A caller's degrade and refuse paths so
 * decide every outcome.
 */
export function buildIsolatedScanner(
  factory: IsolatedScannerFactory,
  data: ScanWorkerData,
  opts?: IsolatedScanOptions,
): IsolatedScanner {
  let built: IsolatedScanner;
  try {
    built = factory(data, opts);
  } catch (error) {
    const failure: IsolatedFailure = {
      status: 'unavailable',
      reason: messageOf(error),
    };
    return {
      scan: () => Promise.resolve(failure),
      scanForMasking: () => Promise.resolve(failure),
      probe: () => Promise.resolve(failure),
      close: () => Promise.resolve(),
    };
  }
  return {
    scan: (text, context, jobOpts) => settleOutcome(() => built.scan(text, context, jobOpts)),
    scanForMasking: (text, jobOpts) => settleOutcome(() => built.scanForMasking(text, jobOpts)),
    probe: (rule) => settleOutcome(() => built.probe(rule)),
    async close() {
      try {
        await built.close();
      } catch {
        // Dropped: the scanner is gone either way.
      }
    },
  };
}

// Every status, so one added to either outcome union fails to compile here
// instead of reading as no outcome.
const OUTCOME_STATUSES = {
  ok: true,
  timeout: true,
  unavailable: true,
} satisfies Record<
  (IsolatedScanOutcome | IsolatedMaskOutcome | IsolatedProbeOutcome)['status'],
  true
>;

async function settleOutcome<T extends { status: string }>(
  run: () => Promise<T>,
): Promise<T | IsolatedFailure> {
  let outcome: T;
  try {
    outcome = await run();
  } catch (error) {
    return { status: 'unavailable', reason: messageOf(error) };
  }
  const status: unknown = (outcome as Partial<T> | null | undefined)?.status;
  return typeof status === 'string' && Object.hasOwn(OUTCOME_STATUSES, status)
    ? outcome
    : { status: 'unavailable', reason: 'the scanner answered no outcome' };
}

// Resolved lazily and once: a process that never isolates a scan never pays for
// the probe, and one that does pays twice at most.
let resolvedWorkerUrl: URL | null | undefined;

/**
 * Where the worker script lives, on both shapes this code ships in.
 *
 * The published plugin bundles each hook into a self-contained `scripts/*.js`
 * on a machine with no `node_modules`, and the worker is one more script beside
 * them — so `./scan-worker.js` resolves against the emitting hook. In the repo
 * (and under vitest) this module is still `src/isolated-scan.ts` and its
 * neighbour is the worker's TypeScript source, which Node loads by stripping
 * the types.
 *
 * `.js` is tried first so a published bundle can never be shadowed by a stray
 * source file. `undefined` — neither present, or a location that is not a file
 * path at all, including a module URL a relative path cannot be resolved
 * against (`data:`, say) — is a real answer: the caller falls back rather than
 * scanning unbounded.
 *
 * The built worker is spelled as a literal `new URL('./…', import.meta.url)`,
 * which static file tracers (Vercel's `@vercel/nft`, say) follow exactly. A URL
 * built from a variable is not followed, and neither is one written as an arrow
 * function's expression body, so a bundle traced from either ships without the
 * worker and drops every rule that needs isolation. A template string is
 * followed, but as a file pattern that can pull in whatever else matches it,
 * so it is not used either. Webpack (`next build`, `next dev`) follows the same
 * literal and FAILS the build when the file is not beside the source, so the
 * call carries `webpackIgnore`. A comment is not part of the syntax tree nft
 * reads, so nft still traces it. Do not drop the comment.
 *
 * The source fallback is derived from that URL at runtime rather than spelled,
 * so no bundle that inlines this module carries the source worker's path as a
 * literal, and a downstream check for the quoted `'./scan-worker.ts'` passes.
 * The branch itself still ships: in a bundle it probes a sibling `.ts` that no
 * published artifact contains, which costs one extra existence check when the
 * built worker is missing. A non-minified esbuild bundle of the worker itself
 * also names its source file in a module-origin comment, so a check that no
 * source worker reference ships has to match the quoted reference, or be
 * scoped to the hook scripts rather than the worker.
 * test/worker-url-literal.test.ts pins the one literal, its comment, the
 * absence of a second, and the probe order.
 */
function resolveWorkerUrl(): URL | undefined {
  if (resolvedWorkerUrl !== undefined) return resolvedWorkerUrl ?? undefined;
  resolvedWorkerUrl = null;
  try {
    const built = new URL(/* webpackIgnore: true */ './scan-worker.js', import.meta.url);
    for (const candidate of [built, sourceTwin(built)]) {
      if (existsSync(fileURLToPath(candidate))) {
        resolvedWorkerUrl = candidate;
        break;
      }
    }
  } catch {
    // Not a file: URL, or not one a relative path resolves against — a
    // single-file executable, or a module loaded from a `data:` URL. Nothing to
    // probe.
  }
  return resolvedWorkerUrl ?? undefined;
}

/**
 * `url` with the `.js` ending its path swapped for `.ts`; the query and the
 * fragment are kept. For the unbundled package this names the worker's unbuilt
 * source beside this module. In a bundle it names a sibling that no published
 * artifact contains, since each bundle builds its worker from its own entry.
 */
export function sourceTwin(url: URL): URL {
  const twin = new URL(url);
  twin.pathname = twin.pathname.replace(/\.js$/, '.ts');
  return twin;
}

export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

// The workers of every scanner in this process that may be using CPU: from the start
// of a job until its end, or until the thread has exited if it was killed or crashed.
// A thread that is compiling a large regex goes on for seconds after `terminate()`.
// The value is an estimate of how many CPUs the worker can keep busy: its own thread,
// and V8's helper threads while it compiles its modules or allocates in a scan. A
// probe and a killed worker give the helpers next to nothing to do.
const busy = new Map<Worker, number>();
const CPUS_ALONE = 1;
const CPUS_WITH_HELPERS = 2;
let busyMs = 0;
let busyReadAt = 0;

/**
 * A running total, up to `now`, of an estimate of the CPU time of the busy workers. The
 * difference between two readings estimates what they used meanwhile. It takes no
 * account of how much of the machine they got, and is not an upper limit: V8 can run
 * more helper threads than `busy` counts.
 */
function busyWorkersMs(now: number): number {
  for (const cpus of busy.values()) busyMs += cpus * (now - busyReadAt);
  busyReadAt = now;
  return busyMs;
}

function setBusy(worker: Worker, cpus: number): void {
  busyWorkersMs(performance.now());
  if (cpus > 0) busy.set(worker, cpus);
  else busy.delete(worker);
}

interface PendingJob {
  id: number;
  // The worker this job was posted to. Every worker event is checked against
  // it, so a thread we already terminated cannot settle a job that belongs to
  // its replacement.
  worker: Worker;
  budgetMs: number;
  // The caller's own limit (IsolatedScanJobOptions.deadlineAt), if it set one.
  deadlineAt: number | undefined;
  startedAt: number;
  // The last index the worker announced, and when it announced it. -1 means
  // "not inside the attributable stage" — before the first rule, past the last
  // one, or a job that never attributes at all.
  progressIndex: number;
  progressAt: number;
  // A probe reports the work done during it; other jobs do not. The reading is
  // taken as the deadline starts, so that loading the worker is not counted.
  measuresWork: boolean;
  workAtStart: number | undefined;
  busyAtStart: number;
  // Runs until the worker says it can take a job; replaced by `timer` on ready.
  startupTimer: ReturnType<typeof setTimeout> | undefined;
  timer: ReturnType<typeof setTimeout> | undefined;
  /** Hands a matching reply to the caller. False when the reply is for another job kind. */
  reply: (message: ScanWorkerMessage) => boolean;
  /** Ends the job without an answer. */
  fail: (outcome: IsolatedFailure) => void;
}

/** What a ready worker counts for in `busy` while it works on `job`. */
function cpusOf(job: PendingJob): number {
  return job.measuresWork ? CPUS_ALONE : CPUS_WITH_HELPERS;
}

/**
 * One worker, reused for every job in this process. Startup (thread + the
 * engine's own copy of the ruleset) is paid once, not per field — a single
 * PreToolUse hook can scan up to `MCP_MAX_LEAF_COUNT` fields, and a worker per
 * field would be the dominant cost of the whole hook.
 */
export function createIsolatedScanner(
  data: ScanWorkerData,
  opts: IsolatedScanOptions = {},
): IsolatedScanner {
  const budgetMs = opts.budgetMs ?? ISOLATED_SCAN_BUDGET_MS;
  const probeBudgetMs = opts.probeBudgetMs ?? ISOLATED_PROBE_BUDGET_MS;
  const startBudgetMs = opts.startBudgetMs ?? ISOLATED_START_BUDGET_MS;
  const minAttributionMs = opts.minAttributionMs ?? ATTRIBUTION_MIN_RULE_MS;

  let worker: Worker | undefined;
  // The worker that has posted `ready`. Compared by identity, so a replacement
  // thread starts unready however many workers came before it.
  let readyWorker: Worker | undefined;
  // Latched once the thread errors or exits on its own. A worker we terminated
  // on a deadline does not latch it — that one is replaceable.
  let broken: string | undefined;
  let closed = false;
  let nextJobId = 1;
  let pending: PendingJob | undefined;
  // Terminations in flight. close() awaits them, so "closed" means the threads
  // are actually gone rather than merely asked to go.
  const terminating = new Set<Promise<unknown>>();
  // Jobs run one at a time. The capture path is already sequential, but the
  // worker holds one job slot, so the chain is what makes that a property of
  // this module rather than an assumption about its callers.
  let chain: Promise<void> = Promise.resolve();

  function clearTimers(job: PendingJob): void {
    if (job.startupTimer !== undefined) clearTimeout(job.startupTimer);
    if (job.timer !== undefined) clearTimeout(job.timer);
  }

  /** Detaches the pending job so exactly one path can end it. */
  function take(): PendingJob | undefined {
    const job = pending;
    if (!job) return undefined;
    pending = undefined;
    // A thread that is loading, killed or crashed is not done with the CPU yet.
    if (readyWorker === job.worker) setBusy(job.worker, 0);
    clearTimers(job);
    // Idle again: the thread must not be what keeps the process alive.
    worker?.unref();
    return job;
  }

  function failPending(outcome: IsolatedFailure): void {
    take()?.fail(outcome);
  }

  function kill(dead: Worker): void {
    if (worker === dead) worker = undefined;
    if (readyWorker === dead) readyWorker = undefined;
    setBusy(dead, CPUS_ALONE);
    // terminate() is what makes the bound hard: it reaches V8's execution
    // terminator and interrupts a spinning regex mid-exec.
    const done = dead.terminate().catch(() => undefined);
    terminating.add(done);
    void done.finally(() => terminating.delete(done));
  }

  function onDeadline(job: PendingJob): void {
    if (pending !== job) return;
    // The worker cannot report which rule hung — it is about to be killed
    // mid-instruction — so the answer is whichever rule it announced last, and
    // only when the evidence says that rule is the CAUSE rather than merely
    // what happened to be running. Both tests have to pass: it ran long enough
    // to matter at all, and it accounts for most of the job. Naming nobody
    // costs one re-measurement next process; naming the wrong rule disables a
    // legitimate detection until someone runs `aka detections unquarantine`.
    const now = performance.now();
    const runningMs = now - job.progressAt;
    const elapsedMs = now - job.startedAt;
    const blamed =
      job.progressIndex >= 0 &&
      runningMs >= minAttributionMs &&
      runningMs >= elapsedMs * ATTRIBUTION_MIN_SHARE;
    const culpritIndex = blamed ? job.progressIndex : undefined;
    const workNow = job.workAtStart === undefined ? undefined : otherThreadsWorkMs();
    const workMs =
      workNow === undefined || job.workAtStart === undefined
        ? undefined
        : Math.max(0, workNow - job.workAtStart);
    // This job's own worker counts as one CPU for all of `elapsedMs`.
    const othersMs = Math.max(0, busyWorkersMs(now) - job.busyAtStart - elapsedMs);
    kill(job.worker);
    failPending({
      status: 'timeout',
      culpritIndex,
      elapsedMs,
      ...(job.measuresWork ? { workMs, othersMs } : {}),
    });
  }

  function ensureWorker(): Worker | { error: string } {
    if (worker) return worker;
    const url = opts.workerUrl ?? resolveWorkerUrl();
    if (!url) {
      return {
        error: 'the scan worker script was not found next to this bundle',
      };
    }
    let started: Worker;
    try {
      started = new Worker(url, { workerData: data });
    } catch (error) {
      return { error: `could not start the scan worker: ${messageOf(error)}` };
    }
    // Reported beside the construction, and for a thread that never answers as
    // much as for one that does — a worker that dies on load still cost a
    // thread. `threadId` is assigned at construction and reads -1 once the
    // thread is gone, so it is taken here rather than read back later.
    opts.onWorkerStart?.(started.threadId);
    // Every handler below is scoped to the worker it was installed for. A
    // thread we terminated on a deadline delivers its 'exit' AFTER the parent
    // has already started a replacement, so an unscoped handler would settle
    // the replacement's job with the dead thread's verdict.
    started.on('message', (message: ScanWorkerMessage) => {
      if (worker !== started) return;
      if (message.kind === 'ready') {
        readyWorker = started;
        const waiting = pending?.worker === started ? pending : undefined;
        setBusy(started, waiting ? cpusOf(waiting) : 0);
        if (waiting) beginDeadline(waiting);
        return;
      }
      if (message.kind === 'progress') {
        if (pending?.worker === started) {
          pending.progressIndex = message.index;
          pending.progressAt = performance.now();
        }
        return;
      }
      // A reply whose id does not match arrived for a job already abandoned on
      // a deadline; the outcome for that job is already decided.
      if (pending?.id !== message.id) return;
      if (message.kind === 'failed') {
        failPending({
          status: 'unavailable',
          reason: `the scan worker failed: ${message.message}`,
        });
        return;
      }
      const job = take();
      // The worker answered the wrong kind of job. Impossible while the id
      // matches, so treat it as the worker being unusable rather than guessing.
      if (job && !job.reply(message)) {
        job.fail({ status: 'unavailable', reason: 'the scan worker answered the wrong job' });
      }
    });
    started.on('error', (error) => {
      if (worker !== started) return;
      broken = messageOf(error);
      worker = undefined;
      if (readyWorker === started) readyWorker = undefined;
      failPending({ status: 'unavailable', reason: `the scan worker crashed: ${broken}` });
    });
    started.on('exit', () => {
      setBusy(started, 0);
      if (worker !== started) return;
      // Reaching here past the identity guard means the thread went on its own:
      // both `kill()` and `close()` clear `worker` before terminating, so a
      // parent-initiated exit returns above. A thread that dies by itself dies
      // the same way again, so latch it — otherwise `filterUnsafeRules` keeps
      // iterating (it warns and continues on `unavailable`) and spends the
      // whole pass budget constructing threads that immediately exit.
      // `??=` leaves a real 'error' message in place; 'error' is emitted first.
      broken ??= 'the scan worker exited before answering';
      worker = undefined;
      if (readyWorker === started) readyWorker = undefined;
      failPending({ status: 'unavailable', reason: 'the scan worker exited before answering' });
    });
    started.unref();
    worker = started;
    return started;
  }

  /** Swaps the startup grace period for the job's own deadline. */
  function beginDeadline(job: PendingJob): void {
    if (job.startupTimer !== undefined) {
      clearTimeout(job.startupTimer);
      job.startupTimer = undefined;
    }
    if (job.timer !== undefined) return;
    job.startedAt = performance.now();
    job.progressAt = job.startedAt;
    job.busyAtStart = busyWorkersMs(job.startedAt);
    if (job.measuresWork) job.workAtStart = otherThreadsWorkMs();
    const budget =
      job.deadlineAt === undefined
        ? job.budgetMs
        : Math.max(0, Math.min(job.budgetMs, job.deadlineAt - job.startedAt));
    job.timer = setTimeout(() => {
      onDeadline(job);
    }, budget);
  }

  interface JobSpec {
    budgetMs: number;
    startBudgetMs?: number | undefined;
    deadlineAt?: number | undefined;
    measuresWork?: boolean;
    build: (id: number) => ScanJob | ProbeJob | MaskScanJob;
    reply: (message: ScanWorkerMessage) => boolean;
  }

  function runOne(spec: JobSpec, fail: (outcome: IsolatedFailure) => void): void {
    if (closed) {
      fail({ status: 'unavailable', reason: 'the scan worker is closed' });
      return;
    }
    if (broken !== undefined) {
      // A thread that died on its own dies the same way again; respawning it
      // would spend a fresh budget to learn nothing.
      fail({ status: 'unavailable', reason: `the scan worker crashed: ${broken}` });
      return;
    }

    const now = performance.now();
    const deadlineAt = spec.deadlineAt;
    if (deadlineAt !== undefined && deadlineAt <= now) {
      // Checked before a thread is built: a caller out of time gets its answer
      // without paying for a start it could never use.
      fail({ status: 'timeout', culpritIndex: undefined, elapsedMs: 0 });
      return;
    }

    const started = ensureWorker();
    if (!(started instanceof Worker)) {
      broken = started.error;
      fail({ status: 'unavailable', reason: started.error });
      return;
    }

    const id = nextJobId++;
    const job: PendingJob = {
      id,
      worker: started,
      budgetMs: spec.budgetMs,
      deadlineAt,
      startedAt: now,
      progressIndex: -1,
      progressAt: now,
      measuresWork: spec.measuresWork === true,
      workAtStart: undefined,
      busyAtStart: 0,
      startupTimer: undefined,
      timer: undefined,
      reply: spec.reply,
      fail,
    };
    pending = job;
    setBusy(started, readyWorker === started ? cpusOf(job) : CPUS_WITH_HELPERS);
    started.ref();

    if (readyWorker === started) {
      beginDeadline(job);
    } else {
      // A worker that never finishes loading must not hang here either.
      const startBudget = spec.startBudgetMs ?? startBudgetMs;
      const callerLimited = deadlineAt !== undefined && deadlineAt - now < startBudget;
      const startWaitMs = callerLimited ? deadlineAt - now : startBudget;
      job.startupTimer = setTimeout(() => {
        if (pending !== job) return;
        kill(job.worker);
        failPending(
          callerLimited
            ? { status: 'timeout', culpritIndex: undefined, elapsedMs: performance.now() - now }
            : {
                status: 'unavailable',
                reason: `the scan worker did not start within ${String(startBudget)}ms`,
              },
        );
      }, startWaitMs);
    }

    try {
      started.postMessage(spec.build(id));
    } catch (error) {
      failPending({
        // The thread went away between the ref and the post.
        status: 'unavailable',
        reason: `could not reach the scan worker: ${messageOf(error)}`,
      });
    }
  }

  /** Queues `spec` behind whatever is already running. */
  function enqueue<T>(spec: (resolve: (outcome: T) => void) => void): Promise<T> {
    const next = chain.then(
      () =>
        new Promise<T>((resolve) => {
          spec(resolve);
        }),
    );
    // Swallow on the CHAIN only, never on `next`: a rejection that stayed in
    // the chain would skip every queued job after it, turning one unexpected
    // throw into a scanner that answers nothing for the rest of the process.
    chain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  return {
    scan(text, context, scanOpts) {
      return enqueue<IsolatedScanOutcome>((resolve) => {
        runOne(
          {
            budgetMs: scanOpts?.budgetMs ?? budgetMs,
            startBudgetMs: scanOpts?.startBudgetMs,
            deadlineAt: scanOpts?.deadlineAt,
            build: (id) => ({
              kind: 'scan',
              id,
              text,
              filePath: context?.filePath,
              eventKind: context?.eventKind,
              writtenRegions: context?.writtenRegions,
              attribute: scanOpts?.attribute === true,
            }),
            reply: (message) => {
              if (message.kind !== 'result') return false;
              resolve({ status: 'ok', findings: message.findings });
              return true;
            },
          },
          resolve,
        );
      });
    },
    scanForMasking(text, scanOpts) {
      return enqueue<IsolatedMaskOutcome>((resolve) => {
        runOne(
          {
            budgetMs: scanOpts?.budgetMs ?? budgetMs,
            startBudgetMs: scanOpts?.startBudgetMs,
            deadlineAt: scanOpts?.deadlineAt,
            build: (id) => ({ kind: 'mask', id, text }),
            reply: (message) => {
              if (message.kind !== 'masked') return false;
              resolve({
                status: 'ok',
                redactions: message.redactions,
                findings: message.findings,
              });
              return true;
            },
          },
          resolve,
        );
      });
    },
    probe(rule) {
      return enqueue<IsolatedProbeOutcome>((resolve) => {
        runOne(
          {
            budgetMs: probeBudgetMs,
            measuresWork: true,
            build: (id) => ({ kind: 'probe', id, rule }),
            reply: (message) => {
              if (message.kind !== 'probed') return false;
              resolve({
                status: 'ok',
                verdict: message.verdict,
                worstMs: message.worstMs,
                corroboratedMs: message.corroboratedMs,
              });
              return true;
            },
          },
          resolve,
        );
      });
    },
    async close() {
      closed = true;
      const live = worker;
      worker = undefined;
      readyWorker = undefined;
      failPending({ status: 'unavailable', reason: 'the scan worker is closed' });
      if (live) kill(live);
      // Every thread this scanner started is gone before close() resolves —
      // "closed" must not mean "asked to close".
      await Promise.all([...terminating]);
    },
  };
}
