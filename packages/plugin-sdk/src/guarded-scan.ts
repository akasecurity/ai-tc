import type { MatchResult, ScanContext } from '@akasecurity/detections';
import { scan } from '@akasecurity/detections';
import type { Rule } from '@akasecurity/schema';

import type { DiagnosticSink } from './diagnostics.ts';
import { diagnosticWriter } from './diagnostics.ts';
import type {
  IsolatedFailure,
  IsolatedMaskOutcome,
  IsolatedScanJobOptions,
  IsolatedScanner,
  IsolatedScannerFactory,
  IsolatedScanOptions,
  IsolatedScanOutcome,
} from './isolated-scan.ts';
import { buildIsolatedScanner, createIsolatedScanner } from './isolated-scan.ts';
import type { RuleProbeGateway } from './rule-quarantine.ts';
import { quarantineRule } from './rule-quarantine.ts';

/**
 * Decides whether a scan runs in-process or under the hard bound, and what to
 * do when the bound fires.
 *
 * The ruleset splits by what stands behind each rule's running time, not by who
 * wrote it. `verified` covers the compiled-in packs, which CI measures against
 * the adversarial battery on every commit, and any rule whose matcher cannot
 * backtrack at all — a keyword matcher compiles one fully-escaped literal per
 * keyword, so no pattern its author supplies can make it catastrophic.
 * `unverified` is what is left: a regex from a pulled or custom pack, which no
 * review gate covers and which only the runtime timing pre-flight stands
 * behind — an empirical verdict a pattern written against that battery can earn
 * while still backtracking forever on real text.
 *
 * So the isolation follows the risk rather than the traffic:
 *
 *   - No unverified rules — the state of a machine that installed nothing extra,
 *     which is the overwhelming majority — and the scan runs in-process exactly
 *     as before. No thread, no message, no added latency at all.
 *   - Any unverified rule, and the WHOLE ruleset moves into the worker. Not the
 *     unverified half: splitting the scan in two would break `requiresNearby`
 *     corroboration across the halves and silently drop findings. Everything
 *     under one bound is also the stronger property.
 *
 * An ordinary scan makes one `scan()` call in the worker, so the isolated cost
 * scales in the ruleset exactly as the in-process cost does. Naming the rule
 * that hung needs a pass that walks the unverified rules one at a time, and
 * that pass is a RETRY of a scan that already timed out — never a tax on the
 * scans that succeed.
 *
 * Degradation never re-runs unverified rules in-process. Doing so would put back
 * the unbounded call the worker exists to prevent, so a scan that loses its
 * worker falls back to the verified rules only, and says so on the diagnostic
 * sink.
 */
export interface GuardedScanner {
  scan(text: string, context?: ScanContext): Promise<MatchResult[]>;
  /**
   * Scan one field in a worker under a hard deadline, with the WHOLE ruleset —
   * the verified rules too — and report the outcome rather than recover from
   * it. For a caller that would rather refuse a field than let its scan run
   * past a host timeout: a hook scanning a field too large to trust an
   * in-process pass with.
   *
   * What it deliberately does NOT do is everything `scan` does after a failure.
   * No attribution retry, which would spend a second budget; no quarantine,
   * since nothing here can tell a slow rule from a large input; and no
   * in-process fallback, which on this path is the very call that could not
   * finish in time. A `timeout` or `unavailable` is the answer, and the caller
   * decides what it means. Nor does it retire isolation for `scan`: the two
   * paths share nothing but the ruleset.
   *
   * One worker serves every bounded scan of this scanner, built on first use,
   * so a caller that never sends a large field never starts it.
   */
  scanBounded(
    text: string,
    context: ScanContext | undefined,
    bound: BoundedScanRequest,
  ): Promise<IsolatedScanOutcome>;
  /**
   * {@link scanBounded}'s masking scan: `scanForMasking` with the whole
   * ruleset over `text`, in the same worker under the same limits, answering
   * every span to redact rather than one scan's findings. A text whose scan
   * could not cover it whole answers `unavailable`.
   */
  scanBoundedForMasking(text: string, bound: BoundedScanRequest): Promise<IsolatedMaskOutcome>;
  /**
   * True once isolation has been retired, which means every pulled/custom-pack
   * regex rule has been dropped for the rest of THIS scanner's life — the rest
   * of the process for a caller that builds one and exits, the rest of one unit
   * of work for a caller that builds one per unit (see `degradeScope`). A
   * caller that records "this input was scanned" must not record it against the
   * full ruleset after this flips.
   */
  degraded(): boolean;
  /**
   * True once a {@link scan} answered without the pulled/custom-pack regex rules.
   * Narrower than {@link degraded}: a scan whose retry finished retires isolation
   * but did use every rule.
   */
  ranWithoutRules(): boolean;
  close(): Promise<void>;
}

/** The limits on one {@link GuardedScanner.scanBounded} call. */
export interface BoundedScanRequest {
  /** The longest the scan may run once the worker has started. */
  budgetMs: number;
  /** The longest to wait for the worker to start, when this call has to start it. */
  startBudgetMs: number;
  /**
   * What is left of the caller's own time, if it has a limit of its own. Both
   * budgets above are clipped to it, so several bounded scans in a row cannot
   * add up past it. Zero or less answers `timeout` without starting a thread.
   */
  remainingMs?: number | undefined;
  /**
   * Whether the caller refuses a field whose scan does not finish. It changes
   * only the diagnostic line, never the outcome. Omitted or true, a failed scan
   * writes one line saying the field was refused — every caller that blocks,
   * denies or withholds on `scanIncomplete`. False is for a caller with no
   * channel to refuse on (a capture hook that observes, never stops): it tells
   * the user itself that the field went through unscanned, so the SDK writes
   * nothing rather than claim an enforcement that never took place.
   */
  refuses?: boolean | undefined;
}

export interface GuardedScanPartition {
  verified: Rule[];
  unverified: Rule[];
}

export interface GuardedScanOptions extends IsolatedScanOptions {
  /**
   * How long a degradation lasts, in the words the degrade warning uses. The
   * default fits a process that builds ONE scanner and exits — every hook — so
   * "the rest of this process" and "the rest of this scanner" are the same
   * span. A caller that builds a scanner per unit of work says so here: the
   * dashboard's folder scan builds one per request precisely so a single hang
   * does not cost a long-running server its pulled rules until it is
   * restarted, and the default sentence would claim exactly that.
   */
  degradeScope?: string | undefined;
}

/**
 * What a {@link createGuardedScanner} builds its isolated scanners with and
 * reports its lines to. Kept apart from {@link GuardedScanOptions}, which is
 * handed unchanged to every isolated scanner it builds.
 */
export interface GuardedScanDependencies {
  /**
   * Builds each isolated scanner. Omitted, {@link createIsolatedScanner}. A
   * throw from it, or from a scan its scanner runs, reads as an unavailable
   * scanner, and a failing `close()` is dropped.
   */
  isolatedScanner?: IsolatedScannerFactory | undefined;
  /**
   * Receives each diagnostic line in place of stderr; a throw from it is
   * dropped. Omitted, the lines go to stderr.
   */
  diagnostics?: DiagnosticSink | undefined;
}

const DEFAULT_DEGRADE_SCOPE = 'the rest of this process';

function warnDegraded(write: DiagnosticSink, scope: string, dropped: number, detail: string): void {
  write(
    `[aka] isolated scanning is off for ${scope}: ${detail}. ` +
      `${String(dropped)} pulled/custom-pack rule(s) are excluded; the built-in packs still run.`,
  );
}

export function createGuardedScanner(
  partition: GuardedScanPartition,
  gateway: Pick<RuleProbeGateway, 'setRuleProbeVerdict'>,
  opts?: GuardedScanOptions,
  dependencies?: GuardedScanDependencies,
): GuardedScanner {
  const degradeScope = opts?.degradeScope ?? DEFAULT_DEGRADE_SCOPE;
  const factory = dependencies?.isolatedScanner ?? createIsolatedScanner;
  const buildIsolated: IsolatedScannerFactory = (data, options) =>
    buildIsolatedScanner(factory, data, options);
  const write = diagnosticWriter(dependencies?.diagnostics);
  const verified = partition.verified;
  let unverified = partition.unverified;
  let isolated: IsolatedScanner | undefined =
    unverified.length > 0 ? buildIsolated({ verified, unverified }, opts) : undefined;
  let retired = false;
  let withoutRules = false;
  // The bounded path's own worker, separate from `isolated` so that neither
  // path's failures change what the other does. Built on first use; each call
  // carries its own budgets through the job options.
  let bounded: IsolatedScanner | undefined;
  let boundedWarned = false;
  let closed = false;

  function inProcess(text: string, context: ScanContext | undefined): MatchResult[] {
    return scan(text, verified, context);
  }

  // One hang costs one bounded recovery per scanner, not one per field. A
  // PreToolUse hook can scan up to MCP_MAX_LEAF_COUNT fields; paying the
  // deadline on each would run the hook past the harness timeout, and a
  // timed-out hook fails open and lets the whole tool call through unscanned —
  // the exact bypass this guards. So the first failure retires isolation, and
  // with it every unverified rule, for the remaining life of this scanner. The
  // next one starts clean: an attributed culprit is quarantined in the shared
  // cache and never loads again, and any rule dropped only as collateral is
  // back. How long that costs is the caller's choice of scanner lifetime — a
  // hook builds one and exits, the dashboard builds one per folder scan.
  async function retire(): Promise<void> {
    const live = isolated;
    isolated = undefined;
    unverified = [];
    if (live) await live.close();
  }

  // Retire BECAUSE something failed, which is the case `degraded()` reports. An
  // ordinary close() retires the worker too but leaves no coverage gap behind
  // it, so it must not set this.
  async function degrade(): Promise<void> {
    retired = true;
    await retire();
  }

  async function guardedScan(
    text: string,
    context: ScanContext | undefined,
  ): Promise<MatchResult[]> {
    const active = isolated;
    if (!active) {
      if (retired) withoutRules = true;
      return inProcess(text, context);
    }

    // `buildIsolated` reports a throw, a rejection or a missing outcome as
    // `unavailable`, so every failure takes the degrade path below.
    let outcome = await active.scan(text, context, { attribute: false });
    if (outcome.status === 'ok') return outcome.findings;

    // A timeout is the one outcome worth a second look. The first pass runs the
    // ruleset in one call and so cannot say which rule hung; this retry walks
    // the unverified rules one at a time on a fresh thread, which is what turns
    // "something hung" into a rule id that can be quarantined for good. It
    // costs a second budget, and only ever once — isolation is retired below
    // whatever this returns.
    if (outcome.status === 'timeout')
      outcome = await active.scan(text, context, { attribute: true });

    const dropped = unverified.length;
    if (outcome.status === 'ok') {
      // The retry finished, so the first timeout was a stall rather than a rule
      // that cannot return. Nothing is blamed and nothing is cached, but
      // isolation still retires: a machine that stalls once stalls again, and
      // paying two budgets per field is the harness timeout this exists to
      // avoid. These findings are real — hand them back.
      warnDegraded(
        write,
        degradeScope,
        dropped,
        'a scan overran its bound once and no rule could be held responsible',
      );
      const findings = outcome.findings;
      await degrade();
      return findings;
    }

    if (outcome.status === 'timeout') {
      const culprit =
        outcome.culpritIndex === undefined ? undefined : unverified[outcome.culpritIndex];
      if (culprit) {
        await quarantineRule(
          gateway,
          culprit,
          outcome.elapsedMs,
          `it did not finish within the ${outcome.elapsedMs.toFixed(0)}ms isolated-scan bound ` +
            `and was terminated; excluded from every later scan.`,
          write,
        );
      }
      warnDegraded(
        write,
        degradeScope,
        dropped,
        culprit
          ? `rule "${culprit.id}" had to be terminated mid-scan`
          : `a scan was terminated at the ${outcome.elapsedMs.toFixed(0)}ms bound and no single ` +
              `rule could be held responsible, so nothing was quarantined and the next process ` +
              `will try these rules again`,
      );
    } else {
      warnDegraded(write, degradeScope, dropped, outcome.reason);
    }

    await degrade();
    withoutRules = true;
    return inProcess(text, context);
  }

  async function runBounded<T extends { status: 'ok' }>(
    bound: BoundedScanRequest,
    run: (
      scanner: IsolatedScanner,
      jobOpts: IsolatedScanJobOptions,
    ) => Promise<T | IsolatedFailure>,
  ): Promise<T | IsolatedFailure> {
    const remainingMs = bound.remainingMs;
    let outcome: T | IsolatedFailure;
    if (closed) {
      outcome = { status: 'unavailable', reason: 'the scan worker is closed' };
    } else if (remainingMs !== undefined && !(remainingMs > 0)) {
      // NaN lands here too: a limit that cannot be read is treated as spent.
      outcome = { status: 'timeout', culpritIndex: undefined, elapsedMs: 0 };
    } else {
      bounded ??= buildIsolated({ verified, unverified }, opts);
      const deadlineAt = remainingMs === undefined ? undefined : performance.now() + remainingMs;
      outcome = await run(bounded, {
        budgetMs: bound.budgetMs,
        startBudgetMs: bound.startBudgetMs,
        deadlineAt,
      });
    }
    // A caller that does not refuse reports the field itself (see `refuses`).
    if (outcome.status !== 'ok' && bound.refuses !== false && !boundedWarned) {
      // Once per scanner: a hook can send many large fields, and one line says
      // what the rest would.
      boundedWarned = true;
      write(
        outcome.status === 'timeout'
          ? `[aka] a large input could not be scanned within its time limit and was refused.`
          : `[aka] a large input could not be scanned and was refused: ${outcome.reason}.`,
      );
    }
    return outcome;
  }

  function scanBounded(
    text: string,
    context: ScanContext | undefined,
    bound: BoundedScanRequest,
  ): Promise<IsolatedScanOutcome> {
    return runBounded(bound, (scanner, jobOpts) => scanner.scan(text, context, jobOpts));
  }

  function scanBoundedForMasking(
    text: string,
    bound: BoundedScanRequest,
  ): Promise<IsolatedMaskOutcome> {
    return runBounded(bound, (scanner, jobOpts) => scanner.scanForMasking(text, jobOpts));
  }

  return {
    scan: guardedScan,
    scanBounded,
    scanBoundedForMasking,
    degraded: () => retired,
    ranWithoutRules: () => withoutRules,
    async close() {
      closed = true;
      const live = bounded;
      bounded = undefined;
      await Promise.all([retire(), live?.close()]);
    },
  };
}
