/**
 * The hard bound under the timing pre-flight.
 *
 * `rule-quarantine.ts` measures a rule against a fixed adversarial battery and
 * caches the verdict. That gate is empirical: it proves a pattern did not
 * backtrack on the inputs the battery constructs, not that it cannot. This
 * suite is built around two patterns that show where that leaves a gap, and
 * asserts the property the battery cannot give — whatever the pattern, the work
 * ends:
 *
 *   - one the battery CLEARS without ever reaching its nested quantifier, and
 *     that then never returns on text the battery has no way to construct,
 *     which is what the isolated `scan` exists for;
 *   - one that hangs the BATTERY ITSELF, which is what the isolated `probe`
 *     exists for. Measuring a rule means driving its own pattern into
 *     backtracking, so the measurement is an unbounded run of an untrusted
 *     pattern too — and it runs first, before any scan.
 *
 * Both of those end at what the parent reports. The last block is about the
 * kill that ends the work, and is the only part of this file that watches the
 * thread rather than the answer.
 */
import { checkRuleTiming } from '@akasecurity/detections';
import type { Rule, RuleProbeVerdict } from '@akasecurity/schema';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type {
  CompleteIsolatedScanOptions,
  IsolatedScanner,
  IsolatedScanOptions,
} from '../src/isolated-scan.ts';
import { createIsolatedScanner } from '../src/isolated-scan.ts';
import type { RuleProbeGateway } from '../src/rule-quarantine.ts';
import { filterUnsafeRules } from '../src/rule-quarantine.ts';
import { otherThreadsWorkMs, workClockMs } from '../src/work-clock.ts';
import { spinCounters } from './helpers/spin-counters.ts';
import type { SpinningWorkerData } from './helpers/spinning-scan-worker.ts';
import { countWorkerStarts } from './helpers/worker-starts.ts';

// The battery derives its probes from a pattern's own literal prefix and
// character classes. `literalPrefix` stops at the first `(`, so this pattern
// reports no prefix at all, and every probe — derived and fixed alike — fails
// at the `zzq` literal before it ever reaches the nested quantifier. The rule
// measures as safe and is admitted to the ruleset. Text that does carry the
// literal then drives `(a+)+$` into exponential backtracking.
// Keep this free of regex metacharacters: it is interpolated into the pattern
// below, and `String.raw` leaves interpolations untouched, so anything with a
// meaning to the engine would change what the pattern matches rather than being
// matched literally. It is also the plain text prefix the hostile input carries.
const BATTERY_BLIND_LITERAL = 'zzq';
const BATTERY_BLIND_PATTERN = String.raw`(?:${BATTERY_BLIND_LITERAL})(a+)+$`;
const BATTERY_BLIND_TEXT = `${BATTERY_BLIND_LITERAL}${'a'.repeat(34)}!`;

// The other half of the gap. This one has no literal prefix at all, so the
// battery's own derived probe is `'a'.repeat(23) + '!'` — and four identical
// alternatives over 23 characters is ~4^23 paths, which does not come back.
// The measurement hangs, so a machine that measures it in-process never even
// reaches the scan it was trying to protect.
const BATTERY_KILLING_PATTERN = String.raw`(a|a|a|a)+$`;

const BUDGET_MS = 3_000;

function regexRule(id: string, pattern: string): Rule {
  return {
    specVersion: 1,
    id,
    name: id,
    category: 'custom',
    severity: 'low',
    matcher: { type: 'regex', pattern, flags: 'g' },
  };
}

const HOSTILE = regexRule('pulled/battery-blind', BATTERY_BLIND_PATTERN);
const BATTERY_KILLER = regexRule('pulled/battery-killer', BATTERY_KILLING_PATTERN);
const SLOW_TO_COMPILE: Rule = {
  ...regexRule('pulled/slow-to-compile', ''),
  matcher: { type: 'regex', pattern: `Ω0${String.raw`\p{L}?`.repeat(300)}z`, flags: 'giu' },
};
const BENIGN = regexRule('pulled/benign', 'AKIA[A-Z0-9]{16}');

// Over the battery's budget and — unlike BATTERY_KILLER — it comes BACK, which
// is the only shape that exercises a real verdict end to end. BATTERY_KILLER
// never returns, so it produces a `timeout` and never a verdict at all, and
// every other rule here clears the budget and reaches `safe` without the
// corroborating clock mattering. Without a rule in this gap, the worker could
// stop reading real work entirely and every case in this file would stay green.
const OVER_BUDGET = regexRule('pulled/over-budget', '^(a+)+$');

// Generous on purpose. `^(a+)+$` measures ~163ms of CPU on an arm64 Mac and a
// Windows runner has been seen at 4-5x that on backtracking work, so the
// shipped 1s budget would decide the case on a slow runner — reporting a
// `timeout` where the assertion is about which VERDICT came back.
const OVER_BUDGET_PROBE_MS = 30_000;

// Startup grace period for every scanner built here, and the reason is the test
// environment rather than the product's. CI runs the type-stripped `.ts` worker
// under vitest with the whole workspace's suites in parallel; a cold start on
// that path has been seen past 5s on a Windows runner, where the SHIPPED path
// starts a bundled 25KB script in ~15ms. Leaving these on the product's own
// ISOLATED_START_BUDGET_MS lets the runner's speed decide whether the assertion
// under test runs at all — the scanner reports `unavailable` and the case fails
// on something it was not written to measure. The two cases that ARE about the
// start budget pass their own value, which wins over this one.
const START_MS = 30_000;

// Applies START_MS unless the case sets its own.
function isolated(
  data: Parameters<typeof createIsolatedScanner>[0],
  opts: Parameters<typeof createIsolatedScanner>[1] = {},
) {
  return createIsolatedScanner(data, { startBudgetMs: START_MS, ...opts });
}

const CRASHING_WORKER = new URL('./helpers/crashing-scan-worker.ts', import.meta.url);
const ENDLESS_WORKER = new URL('./helpers/endless-scan-worker.ts', import.meta.url);
const NEVER_READY_WORKER = new URL('./helpers/never-ready-scan-worker.ts', import.meta.url);
const EXITING_WORKER = new URL('./helpers/exiting-scan-worker.ts', import.meta.url);
const LATE_PROGRESS_WORKER = new URL('./helpers/late-progress-scan-worker.ts', import.meta.url);
const RESTING_WORKER = new URL('./helpers/resting-scan-worker.ts', import.meta.url);
const SPINNING_WORKER = new URL('./helpers/spinning-scan-worker.ts', import.meta.url);

// How long the spinning fixture executes before it answers a job.
const SPIN_MS = 1_500;

// The deadline the kill cases run under. Short enough that it always lands
// while the fixture is still spinning; long enough that a job posted the
// instant the thread said `ready` is always delivered first, so a case that
// counts threads counts every one of them.
const KILL_BUDGET_MS = 600;

// How long a kill is given to land before the first heartbeat reading. Only an
// upper bound on the terminator: it reaches a tight loop at the next back-edge,
// which is microseconds, and reading too early would be the one way these cases
// could fail on a machine that is merely slow.
const KILL_SETTLE_MS = 400;

// How long the counters are watched afterwards.
const KILL_OBSERVE_MS = 2_500;

// The pre-flight's own pass budget must not be what ends the pass below. A rule
// it skips for lack of time is never measured, so it starts no thread — and the
// case would then assert its property over fewer threads than it meant to,
// silently, and most easily on the slow runner where the property matters most.
const PRE_FLIGHT_PASS_MS = Number.POSITIVE_INFINITY;

// A kill case pays a worker START (granted START_MS above) per thread it kills,
// the budget it kills on, and then the fixed observation window — three times
// over for the pre-flight case. Sized above that sum so a case that runs long
// fails on the assertion that names what went wrong, not on the package's 20s
// default, which just says the test timed out.
const KILL_CASE_TIMEOUT_MS = 120_000;

const wait = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

function fakeProbeCache(): RuleProbeGateway {
  const store = new Map<string, { verdict: RuleProbeVerdict; worstProbeMs: number }>();
  return {
    getRuleProbeVerdict: (key) => Promise.resolve(store.get(key)),
    setRuleProbeVerdict: (key, verdict, worstProbeMs) => {
      store.set(key, { verdict, worstProbeMs });
      return Promise.resolve();
    },
  };
}

function spinningWorkerData(counters: SharedArrayBuffer): SpinningWorkerData {
  return { verified: [], unverified: [], counters, spinMs: SPIN_MS };
}

describe('the residual risk the probe battery leaves open', () => {
  it('clears the timing pre-flight and still never returns on the right text', () => {
    // If this ever starts reporting unsafe, the battery grew a probe that
    // catches this shape — good news, and this whole suite would then be
    // testing a rule that never reaches the runtime. Change the pattern rather
    // than deleting the case: the gap is in the approach, not in one pattern.
    //
    // The verdict is the whole property, and it already carries a bound: `safe`
    // IS `worstMs < BUDGET_MS`, the battery's own 100ms budget. A second,
    // tighter assertion on the same number measures nothing extra — the rule
    // and the battery are both fixed, so the only thing that moves this figure
    // is a change to the probe derivation, and the verdict flipping is the loud
    // signal for that. One was asserted here at 10ms and reddened unrelated PRs
    // at 15.5ms on a loaded runner. Do not add another: a margin on a duration
    // nobody can influence is noise with a threshold.
    const verdict = checkRuleTiming(HOSTILE, workClockMs);
    expect(verdict.verdict).toBe('safe');
  });
});

describe('createIsolatedScanner.probe', () => {
  it('measures an ordinary rule and reports the battery verdict', async () => {
    const scanner = isolated({ verified: [], unverified: [] });
    try {
      const outcome = await scanner.probe(BENIGN);
      expect(outcome.status).toBe('ok');
      if (outcome.status !== 'ok') return;
      expect(outcome.verdict).toBe('safe');
      // The whole battery for a real rule is ~2ms at worst on an arm64 Mac; the
      // ceiling is loose enough to survive a loaded Windows runner.
      expect(outcome.worstMs).toBeLessThan(100);
    } finally {
      await scanner.close();
    }
  });

  it('reports the rule the battery clears as safe, so nothing over-quarantines', async () => {
    const scanner = isolated({ verified: [], unverified: [] });
    try {
      const outcome = await scanner.probe(HOSTILE);
      expect(outcome.status).toBe('ok');
      if (outcome.status !== 'ok') return;
      // Same verdict the in-process battery gives. Moving the measurement off
      // this thread must not change what it decides — only where it can be
      // killed. This rule is caught later, by the scan bound.
      expect(outcome.verdict).toBe('safe');
    } finally {
      await scanner.close();
    }
  });

  it('reads real work in the worker, so an over-budget rule is still quarantinable', async () => {
    // The product path for the corroborating clock, and the ONLY case that
    // reaches it: `checkRuleTiming` runs inside the worker, so the clock it is
    // handed there is not observable from this thread except through the verdict
    // that comes back.
    //
    // What this catches is the worker handing over a clock that reports no work.
    // That is not a crash and not a slow scan — every breach would come back
    // `uncorroborated`, nothing would ever be cached, and the machine would
    // re-measure a genuinely catastrophic rule in every hook process for ever.
    // Convergence is the property, and its absence is silent.
    const scanner = isolated(
      { verified: [], unverified: [] },
      { probeBudgetMs: OVER_BUDGET_PROBE_MS },
    );
    try {
      const outcome = await scanner.probe(OVER_BUDGET);
      expect(outcome.status).toBe('ok');
      if (outcome.status !== 'ok') return;
      expect(
        outcome.verdict,
        "a catastrophic pattern is CPU-bound by construction, so the worker's work clock must " +
          'corroborate it. `uncorroborated` here means the worker is not reading real work and ' +
          'no rule on this machine can ever be quarantined again.',
      ).toBe('over-budget');
    } finally {
      await scanner.close();
    }
  }, 60_000);

  it('terminates a pattern that hangs the battery itself', async () => {
    // This is the case an in-process pre-flight cannot survive: measuring the
    // rule IS running it, so the gate meant to catch a catastrophic pattern is
    // itself hung by one. Left on the calling thread this call never returns
    // and the hook is killed by the harness — which fails open, unscanned.
    const scanner = isolated({ verified: [], unverified: [] }, { probeBudgetMs: 1_500 });
    try {
      const started = performance.now();
      const outcome = await scanner.probe(BATTERY_KILLER);
      const elapsedMs = performance.now() - started;

      expect(outcome.status).toBe('timeout');
      // A loose ceiling: the assertion is "the measurement ended", not "it
      // ended in exactly N ms".
      expect(elapsedMs).toBeLessThan(1_500 * 8);
    } finally {
      await scanner.close();
    }
  });

  it('keeps measuring after a terminated probe', async () => {
    // A hostile rule in the middle of a pack must not deny the rest of the pack
    // its verdict — the thread it killed is replaceable.
    const scanner = isolated({ verified: [], unverified: [] }, { probeBudgetMs: 1_000 });
    try {
      expect((await scanner.probe(BATTERY_KILLER)).status).toBe('timeout');
      const after = await scanner.probe(BENIGN);
      expect(after.status).toBe('ok');
      if (after.status !== 'ok') return;
      expect(after.verdict).toBe('safe');
    } finally {
      await scanner.close();
    }
  });

  // The second one spends its time in V8's regex compiler, where the thread answers
  // nothing from outside until it is done.
  //
  // Compared with this test's own reading of the same stretch, never with a number of
  // milliseconds: how much CPU a second buys is up to the machine. The scan loads the
  // worker first, so that loading it is in neither reading.
  it.each([
    { spends: 'matching', rule: BATTERY_KILLER },
    { spends: 'compiling', rule: SLOW_TO_COMPILE },
  ])('reports the work of a pattern terminated while $spends', async ({ rule }) => {
    const scanner = isolated({ verified: [], unverified: [] }, { probeBudgetMs: 1_000 });
    try {
      expect((await scanner.scan('', undefined, { budgetMs: START_MS })).status).toBe('ok');
      const before = otherThreadsWorkMs() ?? NaN;
      const outcome = await scanner.probe(rule);
      const spent = (otherThreadsWorkMs() ?? NaN) - before;
      expect(outcome.status).toBe('timeout');
      if (outcome.status !== 'timeout') return;
      expect(spent).toBeGreaterThan(0);
      expect(outcome.workMs).toBeGreaterThan(spent / 2);
      expect(outcome.othersMs).toBeCloseTo(0, 3);
    } finally {
      await scanner.close();
    }
  });

  it.each(['idle', 'blocked'])(
    'reports little work beside a thread that was %s until the deadline',
    async (state) => {
      const scanner = isolated(
        { verified: [], unverified: [] },
        { probeBudgetMs: 300, workerUrl: RESTING_WORKER },
      );
      try {
        const outcome = await scanner.probe({ ...BENIGN, id: `pulled/${state}` });
        expect(outcome.status).toBe('timeout');
        if (outcome.status !== 'timeout') return;
        expect(outcome.workMs).toBeLessThan(outcome.elapsedMs / 2);
      } finally {
        await scanner.close();
      }
    },
  );
});

// The work reading covers every thread of the process, so CPU of one scanner's worker
// shows up in the reading of another scanner's probe.
describe('what a terminated probe leaves in the verdict cache', () => {
  const NO_RULES = { verified: [], unverified: [] };
  const STALLED = { probeBudgetMs: 300, workerUrl: RESTING_WORKER };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  // Replaces the CPU clock of the process: its other threads use `cpus` CPUs, however
  // much the machine gives them. The workers have a `process` of their own.
  function otherThreadsUse(cpus: number): void {
    vi.spyOn(process, 'threadCpuUsage').mockReturnValue({ user: 0, system: 0 });
    vi.spyOn(process, 'cpuUsage').mockImplementation(() => ({
      user: cpus * performance.now() * 1000,
      system: 0,
    }));
  }

  async function preflight(scanner: IsolatedScanner, rule: Rule) {
    const written: string[] = [];
    const lines: string[] = [];
    const safe = await filterUnsafeRules(
      [rule],
      {
        getRuleProbeVerdict: () => Promise.resolve(undefined),
        setRuleProbeVerdict: (_key, verdict) => {
          written.push(verdict);
          return Promise.resolve();
        },
      },
      { prober: scanner, diagnostics: (line) => lines.push(line) },
    );
    expect(safe).toEqual([]);
    return { written, line: lines.join('\n') };
  }

  it.each(['idle', 'blocked'])('is nothing when its thread was %s', async (state) => {
    otherThreadsUse(0);
    const scanner = isolated(NO_RULES, STALLED);
    try {
      const { written, line } = await preflight(scanner, { ...BENIGN, id: `pulled/${state}` });
      expect(written).toEqual([]);
      expect(line).toContain('spent only 0.0ms of CPU');
    } finally {
      await scanner.close();
    }
  });

  it('is nothing when it stalled while the worker of another scanner burned CPU', async () => {
    const neighbour = isolated(NO_RULES, {
      probeBudgetMs: KILL_CASE_TIMEOUT_MS,
      workerUrl: ENDLESS_WORKER,
    });
    const stalled = isolated(NO_RULES, { ...STALLED, probeBudgetMs: 1_000 });
    const burning = neighbour.probe(BENIGN);
    try {
      expect((await preflight(stalled, BENIGN)).written).toEqual([]);
    } finally {
      await Promise.all([neighbour.close(), stalled.close()]);
      await burning;
    }
  });

  // The neighbour has a job for the whole probe. A scan allocates, so V8's helpers can
  // use a second CPU for it; a probe does not. The neighbour is loaded first, because a
  // worker that is loading counts for two whatever its job is.
  it.each([
    { job: 'probe' as const, cpus: 1, written: [], says: 'cannot be pinned on the pattern' },
    { job: 'probe' as const, cpus: 2, written: ['quarantined'], says: 'quarantined rule' },
    { job: 'scan' as const, cpus: 2, written: [], says: 'cannot be pinned on the pattern' },
    { job: 'mask' as const, cpus: 2, written: [], says: 'cannot be pinned on the pattern' },
    { job: 'scan' as const, cpus: 3, written: ['quarantined'], says: 'quarantined rule' },
  ])('is $written when $cpus CPUs were used beside a worker with a $job', async (c) => {
    const neighbour = isolated(NO_RULES, { ...STALLED, probeBudgetMs: KILL_CASE_TIMEOUT_MS });
    const probing = isolated(NO_RULES, STALLED);
    await neighbour.scan('');
    const long = { budgetMs: KILL_CASE_TIMEOUT_MS };
    const burning =
      c.job === 'probe'
        ? neighbour.probe(BENIGN)
        : c.job === 'scan'
          ? neighbour.scan('rest', undefined, long)
          : neighbour.scanForMasking('rest', long);
    otherThreadsUse(c.cpus);
    try {
      const { written, line } = await preflight(probing, BENIGN);
      expect(written).toEqual(c.written);
      expect(line).toContain(c.says);
    } finally {
      await Promise.all([neighbour.close(), probing.close()]);
      await burning;
    }
  });

  it('allows for a scan that another scanner began and ended meanwhile', async () => {
    const neighbour = isolated({ verified: [BENIGN], unverified: [] });
    const stalled = isolated(NO_RULES, { ...STALLED, probeBudgetMs: 1_000 });
    try {
      // Loads both workers, so that the deadline of the probe runs from its call.
      await Promise.all([stalled.scan(''), neighbour.scan('')]);
      const probing = stalled.probe(BENIGN);
      await wait(0);
      expect((await neighbour.scan('nothing here')).status).toBe('ok');
      const outcome = await probing;
      expect(outcome.status).toBe('timeout');
      if (outcome.status !== 'timeout') return;
      expect(outcome.othersMs).toBeGreaterThan(0.001);
      expect(outcome.othersMs).toBeLessThan(outcome.elapsedMs * 2);
    } finally {
      await Promise.all([neighbour.close(), stalled.close()]);
    }
  });

  // Real workers and the real CPU clock. Both patterns hang, and the neighbour is
  // still at it when the other probe is terminated, so the estimate for it is one
  // CPU for the whole of that probe.
  it('estimates one CPU for a probe hanging in another scanner', async () => {
    const neighbour = isolated(NO_RULES, { probeBudgetMs: KILL_CASE_TIMEOUT_MS });
    const stalled = isolated(NO_RULES, { probeBudgetMs: 1_000 });
    let neighbourEnded = false;
    try {
      await Promise.all([neighbour.scan(''), stalled.scan('')]);
      void neighbour.probe(BATTERY_KILLER).then(() => {
        neighbourEnded = true;
      });
      await wait(0);
      const before = otherThreadsWorkMs() ?? NaN;
      const outcome = await stalled.probe(BATTERY_KILLER);
      const spent = (otherThreadsWorkMs() ?? NaN) - before;
      expect(neighbourEnded).toBe(false);
      expect(outcome.status).toBe('timeout');
      if (outcome.status !== 'timeout') return;
      expect(outcome.othersMs).toBeGreaterThan(outcome.elapsedMs * 0.5);
      expect(outcome.othersMs).toBeLessThan(outcome.elapsedMs * 1.5);
      // The reading covers both threads, so it matches this test's own reading of the
      // same stretch: the estimate is not taken off it.
      expect(spent).toBeGreaterThan(0);
      expect(outcome.workMs).toBeGreaterThan(spent * 0.8);
    } finally {
      await Promise.all([neighbour.close(), stalled.close()]);
    }
  });

  it('allows more than one CPU for a worker that is still loading', async () => {
    const loading = isolated(NO_RULES, { workerUrl: NEVER_READY_WORKER });
    const stalled = isolated(NO_RULES, STALLED);
    const starting = loading.probe(BENIGN);
    try {
      const outcome = await stalled.probe(BENIGN);
      expect(outcome.status).toBe('timeout');
      if (outcome.status !== 'timeout') return;
      expect(outcome.othersMs).toBeGreaterThan(outcome.elapsedMs * 1.5);
    } finally {
      await Promise.all([loading.close(), stalled.close()]);
      await starting;
    }
  });

  it('allows for a killed worker until it has exited, and not for an idle one', async () => {
    const killed = isolated(NO_RULES, { ...STALLED, workerUrl: ENDLESS_WORKER });
    const idle = isolated(NO_RULES, STALLED);
    const during = isolated(NO_RULES, STALLED);
    const after = isolated(NO_RULES, STALLED);
    const othersMs = async (scanner: IsolatedScanner): Promise<number | undefined> => {
      const outcome = await scanner.probe(BENIGN);
      return outcome.status === 'timeout' ? outcome.othersMs : undefined;
    };
    try {
      await Promise.all([idle.scan(''), during.scan('')]);
      expect((await killed.probe(BENIGN)).status).toBe('timeout');
      expect(await othersMs(during)).toBeGreaterThan(0.001);
      await Promise.all([killed.close(), during.close()]);
      expect(await othersMs(after)).toBeCloseTo(0, 3);
    } finally {
      await Promise.all([idle.close(), killed.close(), during.close(), after.close()]);
    }
  });
});

describe('createIsolatedScanner.scan', () => {
  it('returns the findings of the whole ruleset', async () => {
    const scanner = isolated({ verified: [BENIGN], unverified: [] });
    try {
      const outcome = await scanner.scan('key AKIA0123456789ABCDEF here');
      expect(outcome.status).toBe('ok');
      if (outcome.status !== 'ok') return;
      expect(outcome.findings.map((f) => f.ruleId)).toEqual(['pulled/benign']);
      expect(outcome.findings[0]?.rawMatch).toBe('AKIA0123456789ABCDEF');
    } finally {
      await scanner.close();
    }
  });

  it('carries the capture kind across the worker boundary', async () => {
    // A rule scoped to tool_use only fires when the job's eventKind reaches
    // the worker's scan() call. Dropping it on either side of the wire would
    // skip the rule on every kind, so both directions are pinned.
    const toolUseOnly: Rule = {
      ...regexRule('pulled/tool-use-only', 'AKIA[A-Z0-9]{16}'),
      appliesTo: { eventKinds: ['tool_use'] },
    };
    const scanner = isolated({ verified: [], unverified: [toolUseOnly] });
    try {
      const text = 'key AKIA0123456789ABCDEF here';
      const asToolUse = await scanner.scan(text, { eventKind: 'tool_use' });
      expect(asToolUse.status).toBe('ok');
      if (asToolUse.status !== 'ok') return;
      expect(asToolUse.findings.map((f) => f.ruleId)).toEqual(['pulled/tool-use-only']);

      const asResponse = await scanner.scan(text, { eventKind: 'response' });
      expect(asResponse.status).toBe('ok');
      if (asResponse.status !== 'ok') return;
      expect(asResponse.findings).toEqual([]);
    } finally {
      await scanner.close();
    }
  });

  it('carries the written regions across the worker boundary', async () => {
    // A code_flaw match inside a region of a tool_use job drops only when the
    // regions reach the worker's scan() call; outside them it stays.
    const flaw: Rule = { ...regexRule('pulled/flaw', 'pickle\\.loads\\('), category: 'code_flaw' };
    const scanner = isolated({ verified: [], unverified: [flaw] });
    try {
      const text = 'x pickle.loads(b) y; pickle.loads(c)';
      const inside = [{ start: 0, end: 20 }];
      const withRegions = await scanner.scan(text, {
        eventKind: 'tool_use',
        writtenRegions: inside,
      });
      expect(withRegions.status).toBe('ok');
      if (withRegions.status !== 'ok') return;
      expect(withRegions.findings.map((f) => f.span.start)).toEqual([21]);
      const without = await scanner.scan(text, { eventKind: 'tool_use' });
      expect(without.status).toBe('ok');
      if (without.status !== 'ok') return;
      expect(without.findings).toHaveLength(2);
    } finally {
      await scanner.close();
    }
  });

  it('carries the written file of a region, so a rule scoped to another extension keeps its finding', async () => {
    const flaw: Rule = {
      ...regexRule('pulled/flaw', 'pickle\\.loads\\('),
      category: 'code_flaw',
      appliesTo: { extensions: ['.py'] },
    };
    const scanner = isolated({ verified: [], unverified: [flaw] });
    try {
      const text = 'x pickle.loads(b) y';
      for (const [filePath, kept] of [
        ['a.py', 0],
        ['notes.txt', 1],
      ] as const) {
        const outcome = await scanner.scan(text, {
          eventKind: 'tool_use',
          writtenRegions: [{ start: 0, end: 19, filePath }],
        });
        expect(outcome.status).toBe('ok');
        if (outcome.status !== 'ok') return;
        expect(outcome.findings).toHaveLength(kept);
      }
    } finally {
      await scanner.close();
    }
  });

  it('ignores written regions that are not a sorted list of in-range integer spans', async () => {
    const flaw: Rule = { ...regexRule('pulled/flaw', 'pickle\\.loads\\('), category: 'code_flaw' };
    const scanner = isolated({ verified: [], unverified: [flaw] });
    try {
      // The match is at 2..15; every list below would drop it if it were
      // accepted, so a finding that survives proves the list was ignored.
      const text = 'x pickle.loads(b) y';
      const bad: unknown[] = [
        [{ start: 0, end: 100 }],
        [{ start: -1, end: 19 }],
        [
          { start: 0, end: 19 },
          { start: 19, end: 19 },
        ],
        [{ start: 0.5, end: 19 }],
        [
          { start: 0, end: 19 },
          { start: 5, end: 19 },
        ],
        [
          { start: 10, end: 19 },
          { start: 0, end: 19 },
        ],
        [{ start: '0', end: 19 }],
        [{ start: 0, end: 19, filePath: 7 }],
        [null],
        'all',
      ];
      for (const writtenRegions of bad) {
        const outcome = await scanner.scan(text, {
          eventKind: 'tool_use',
          writtenRegions: writtenRegions as { start: number; end: number }[],
        });
        expect(outcome.status).toBe('ok');
        if (outcome.status !== 'ok') return;
        expect(outcome.findings).toHaveLength(1);
      }
      const long = `pickle.loads(b)${' '.repeat(100)}`;
      const tooMany = [{ start: 0, end: 15 }];
      for (let i = 20; i < 84; i++) tooMany.push({ start: i, end: i + 1 });
      expect(tooMany).toHaveLength(65);
      const capped = await scanner.scan(long, { eventKind: 'tool_use', writtenRegions: tooMany });
      expect(capped.status === 'ok' && capped.findings.length).toBe(1);
      const sixtyFour = await scanner.scan(long, {
        eventKind: 'tool_use',
        writtenRegions: tooMany.slice(0, 64),
      });
      expect(sixtyFour.status === 'ok' && sixtyFour.findings.length).toBe(0);
      const good = await scanner.scan(text, {
        eventKind: 'tool_use',
        writtenRegions: [{ start: 0, end: text.length }],
      });
      expect(good.status === 'ok' && good.findings.length).toBe(0);
    } finally {
      await scanner.close();
    }
  });

  it('refuses a job whose eventKind is not an EventKind', async () => {
    const scanner = isolated({ verified: [BENIGN], unverified: [] });
    try {
      const outcome = await scanner.scan('key AKIA0123456789ABCDEF here', {
        eventKind: 'tool-use' as unknown as 'tool_use',
      });
      expect(outcome.status).toBe('unavailable');
      if (outcome.status !== 'unavailable') return;
      expect(outcome.reason).toContain('unknown event kind "tool-use"');
    } finally {
      await scanner.close();
    }
  });

  it('blames nobody when it was not asked to attribute', async () => {
    // The cost of naming a rule is a whole extra pass over the unverified
    // rules, so an ordinary scan does not pay it: one scan() call, no progress
    // messages, and therefore no culprit. This is what keeps the isolated cost
    // scaling like the in-process cost.
    const scanner = isolated(
      { verified: [], unverified: [BENIGN, HOSTILE] },
      { budgetMs: BUDGET_MS, minAttributionMs: 50 },
    );
    try {
      expect((await scanner.scan('nothing to find here')).status).toBe('ok');
      const outcome = await scanner.scan(BATTERY_BLIND_TEXT);
      expect(outcome.status).toBe('timeout');
      if (outcome.status !== 'timeout') return;
      expect(outcome.culpritIndex).toBeUndefined();
    } finally {
      await scanner.close();
    }
  });

  it('terminates a rule that never returns, and says which one it was', async () => {
    const scanner = isolated(
      { verified: [], unverified: [BENIGN, HOSTILE] },
      { budgetMs: BUDGET_MS, minAttributionMs: 50 },
    );
    try {
      // Warm the thread on a scan that finishes, so the deadline below is spent
      // on the hostile rule rather than on worker startup.
      expect((await scanner.scan('nothing to find here')).status).toBe('ok');

      const started = performance.now();
      const outcome = await scanner.scan(BATTERY_BLIND_TEXT, undefined, { attribute: true });
      const elapsedMs = performance.now() - started;

      expect(outcome.status).toBe('timeout');
      if (outcome.status !== 'timeout') return;
      // Index 1 of `unverified` — the hostile rule, not its benign neighbour.
      expect(outcome.culpritIndex).toBe(1);
      // The scan itself has no upper bound at all: left alone this text runs for
      // longer than any test suite would wait. A loose ceiling is the point —
      // the assertion is "it ended", not "it ended in exactly N ms".
      expect(elapsedMs).toBeLessThan(BUDGET_MS * 5);
    } finally {
      await scanner.close();
    }
  });

  it('names the rule at the SHIPPED attribution default, not just a test override', async () => {
    // Every other attributing case lowers minAttributionMs to 50ms so it can
    // use a short budget. That leaves the 500ms default — the guard that
    // decides whether a real machine ever quarantines anything — unexercised in
    // both directions. This is the "it still fires" half.
    const scanner = isolated(
      { verified: [], unverified: [BENIGN, HOSTILE] },
      { budgetMs: BUDGET_MS },
    );
    try {
      expect((await scanner.scan('nothing to find here')).status).toBe('ok');
      const outcome = await scanner.scan(BATTERY_BLIND_TEXT, undefined, { attribute: true });
      expect(outcome.status).toBe('timeout');
      if (outcome.status !== 'timeout') return;
      expect(outcome.culpritIndex).toBe(1);
    } finally {
      await scanner.close();
    }
  });

  it('blames nobody for a rule that was merely resident when the deadline landed', async () => {
    // …and the "it holds back" half. This worker announces rule 1 late and then
    // hangs, which is what a machine freezing mid-scan looks like from the
    // parent: rule 1's residency (~1.2s) clears the shipped 500ms floor easily,
    // but is a minority of the ~3s job. A floor alone would quarantine rule 1
    // forever on that; the share test is what refuses.
    const scanner = isolated(
      { verified: [], unverified: [BENIGN, HOSTILE] },
      { budgetMs: BUDGET_MS, workerUrl: LATE_PROGRESS_WORKER },
    );
    try {
      const outcome = await scanner.scan('anything', undefined, { attribute: true });
      expect(outcome.status).toBe('timeout');
      if (outcome.status !== 'timeout') return;
      expect(outcome.culpritIndex).toBeUndefined();
    } finally {
      await scanner.close();
    }
  });

  it('blames nobody when the hang is not inside a single unverified rule', async () => {
    // The hostile rule is verified here, so it is only ever run as part of the
    // combined pass — the stage the parent must not attribute to any one rule.
    const scanner = isolated(
      { verified: [HOSTILE], unverified: [BENIGN] },
      { budgetMs: BUDGET_MS, minAttributionMs: 50 },
    );
    try {
      expect((await scanner.scan('nothing to find here')).status).toBe('ok');

      const outcome = await scanner.scan(BATTERY_BLIND_TEXT, undefined, { attribute: true });
      expect(outcome.status).toBe('timeout');
      if (outcome.status !== 'timeout') return;
      expect(outcome.culpritIndex).toBeUndefined();
    } finally {
      await scanner.close();
    }
  });

  it('keeps scanning on a fresh thread after a deadline', async () => {
    // A thread killed on a deadline is replaceable, and the replacement must
    // answer for itself. The trap is that the dead thread's 'exit' arrives
    // AFTER the parent has already started the next job, so a handler that is
    // not scoped to its own worker settles the WRONG job — the next scan comes
    // back "the scan worker exited before answering" while a perfectly healthy
    // thread is running it.
    const starts = countWorkerStarts();
    const scanner = isolated(
      { verified: [], unverified: [BENIGN, HOSTILE] },
      { budgetMs: 1_500, minAttributionMs: 50, onWorkerStart: starts.onWorkerStart },
    );
    try {
      expect((await scanner.scan(BATTERY_BLIND_TEXT)).status).toBe('timeout');

      const after = await scanner.scan('key AKIA0123456789ABCDEF here');
      expect(after.status).toBe('ok');
      if (after.status !== 'ok') return;
      expect(after.findings.map((f) => f.ruleId)).toEqual(['pulled/benign']);
      // On a FRESH thread: the second scan is answered by a second worker, not
      // by the one that was terminated. This is the positive half of the two
      // "does not respawn" cases below — without it, their count of 1 would
      // also be satisfied by a scanner that never replaced a worker at all.
      expect(starts.count()).toBe(2);
    } finally {
      await scanner.close();
    }
  });
});

describe('createIsolatedScanner.scanForMasking', () => {
  const key = ['AK', 'IA', 'Q'.repeat(16)].join('');
  const pointer = `[[aka:secret:AE.${'A'.repeat(26)}.${'B'.repeat(16)}]]`;

  it('returns the redactions and findings of the whole ruleset, pointers excluded', async () => {
    const scanner = isolated({ verified: [], unverified: [BENIGN] });
    try {
      const text = `a ${key} b ${pointer} c`;
      const outcome = await scanner.scanForMasking(text);
      expect(outcome.status).toBe('ok');
      if (outcome.status !== 'ok') return;
      expect(outcome.findings.map((f) => f.rawMatch)).toEqual([key]);
      expect(new Set(outcome.redactions.map((f) => f.rawMatch))).toEqual(new Set([key]));
    } finally {
      await scanner.close();
    }
  });

  it('scans past the regex input limit', async () => {
    const scanner = isolated({ verified: [], unverified: [BENIGN] });
    try {
      const text = `${'.'.repeat(216_000)} ${key}`;
      const outcome = await scanner.scanForMasking(text);
      expect(outcome.status).toBe('ok');
      if (outcome.status !== 'ok') return;
      expect(outcome.findings.map((f) => f.span.start)).toEqual([text.indexOf(key)]);
    } finally {
      await scanner.close();
    }
  });

  it('answers unavailable when a checked rule stops at its match ceiling', async () => {
    const everyChar: Rule = { ...regexRule('pulled/every-char', 'a'), category: 'secret' };
    const scanner = isolated({ verified: [], unverified: [everyChar] });
    try {
      const outcome = await scanner.scanForMasking('a'.repeat(15_000));
      expect(outcome.status).toBe('unavailable');
      if (outcome.status !== 'unavailable') return;
      expect(outcome.reason).toContain('could not cover the whole text');
    } finally {
      await scanner.close();
    }
  });

  it('ends a rule that never returns at the deadline', async () => {
    const scanner = isolated({ verified: [], unverified: [HOSTILE] }, { budgetMs: BUDGET_MS });
    try {
      expect((await scanner.scanForMasking(BATTERY_BLIND_TEXT)).status).toBe('timeout');
    } finally {
      await scanner.close();
    }
  });

  it('answers nothing once closed', async () => {
    const scanner = isolated({ verified: [BENIGN], unverified: [] });
    await scanner.close();
    expect((await scanner.scanForMasking('anything')).status).toBe('unavailable');
  });
});

describe('createIsolatedScanner.onWorkerStart', () => {
  // Everything asserting a worker COUNT elsewhere leans on this seam reporting
  // one thread per construction and nothing else. That claim is about a real
  // thread, so it is checked against one here rather than against the helper
  // that tallies the notifications.
  it('reports one start per thread built, and none before the first job', async () => {
    const starts = countWorkerStarts();
    const scanner = isolated(
      { verified: [BENIGN], unverified: [] },
      { onWorkerStart: starts.onWorkerStart },
    );
    try {
      // Constructing a scanner starts nothing: a machine whose verdicts are all
      // cached, and every caller that never reaches a scan, pays no thread.
      expect(starts.count()).toBe(0);

      expect((await scanner.scan('key AKIA0123456789ABCDEF here')).status).toBe('ok');
      expect(starts.count()).toBe(1);
      expect(starts.ids()).toHaveLength(1);

      // Pooled — the second job reuses the thread rather than building one, and
      // a probe is a job like any other.
      expect((await scanner.scan('nothing here')).status).toBe('ok');
      expect((await scanner.probe(BENIGN)).status).toBe('ok');
      expect(starts.count()).toBe(1);
    } finally {
      await scanner.close();
    }
  });

  it('reports a thread that never answers, because it cost one anyway', async () => {
    // A worker that throws on load is constructed, scheduled and torn down, so
    // the count has to include it — otherwise "starts no worker" would be
    // satisfied by a path that starts one and loses it.
    const starts = countWorkerStarts();
    const scanner = isolated(
      { verified: [], unverified: [BENIGN] },
      { budgetMs: 10_000, workerUrl: CRASHING_WORKER, onWorkerStart: starts.onWorkerStart },
    );
    try {
      expect((await scanner.scan('anything')).status).toBe('unavailable');
      expect(starts.count()).toBe(1);
    } finally {
      await scanner.close();
    }
  });

  it('reports nothing once closed, because nothing is built', async () => {
    // The one unavailable outcome that constructs nothing at all: a closed
    // scanner answers before it looks for a worker. A count of 1 here would
    // mean the seam fires on an intent to start rather than on a start.
    const starts = countWorkerStarts();
    const scanner = isolated(
      { verified: [], unverified: [BENIGN] },
      { onWorkerStart: starts.onWorkerStart },
    );
    await scanner.close();
    expect((await scanner.scan('anything')).status).toBe('unavailable');
    expect((await scanner.probe(BENIGN)).status).toBe('unavailable');
    expect(starts.count()).toBe(0);
  });
});

/**
 * Everything above asserts what the PARENT does when a deadline fires: the
 * outcome it returns, the rule it names, the thread it starts next. None of
 * that needs the worker to have actually stopped — replace `terminate()` in
 * `kill()` with a no-op and every one of those cases still passes, because a
 * rule that never returns reports nothing either way.
 *
 * `terminate()` is the whole reason a worker was the answer, though: it reaches
 * V8's execution terminator and interrupts a spinning regex, which nothing on
 * the calling thread can do. Without it the deadline is bookkeeping — the
 * caller is told the scan ended while a thread keeps burning a core on the
 * pattern that hung it.
 *
 * So these cases watch the thread instead of the answer. The fixture spins for
 * a fixed stretch and then reports completion through shared memory, and a
 * killed thread must show neither a heartbeat nor a completion after the fact.
 *
 * NOTHING HERE ASSERTS AN ELAPSED TIME. The two readings are exhaustive over a
 * thread that was not stopped: at any instant it is either still executing (the
 * heartbeat moves) or has finished (the completion count moves), so a runner
 * slow enough to blunt one signal sharpens the other. The wall-clock constants
 * are waits, and waiting longer only ever makes these cases safer.
 */
describe('the kill behind the deadline', () => {
  it(
    'lets the fixture finish when no deadline fires, so the counters mean something',
    async () => {
      // The control for both cases below. A `completed` count that can never
      // reach 1 asserts nothing when it reads 0 — a mistyped slot index, a
      // buffer that never crossed into the thread, or a fixture that answers
      // without spinning would all look exactly like a successful kill.
      const counters = spinCounters();
      const scanner = isolated(spinningWorkerData(counters.buffer), {
        // Far above the spin: this case is about the fixture, not the bound.
        budgetMs: SPIN_MS * 10,
        workerUrl: SPINNING_WORKER,
      });
      try {
        expect((await scanner.scan('anything')).status).toBe('ok');
        expect(counters.entered()).toBe(1);
        expect(counters.heartbeat()).toBeGreaterThan(0);
        expect(counters.completed()).toBe(1);
      } finally {
        await scanner.close();
      }
    },
    KILL_CASE_TIMEOUT_MS,
  );

  it(
    'stops the scan thread, so the work it was doing never finishes',
    async () => {
      const counters = spinCounters();
      const scanner = isolated(spinningWorkerData(counters.buffer), {
        budgetMs: KILL_BUDGET_MS,
        workerUrl: SPINNING_WORKER,
      });
      try {
        expect((await scanner.scan('anything')).status).toBe('timeout');
        // The thread reached the work — otherwise the readings below would be
        // about a job that never started.
        expect(counters.entered()).toBe(1);

        await wait(KILL_SETTLE_MS);
        const beat = counters.heartbeat();
        await wait(KILL_OBSERVE_MS);

        // It executed no further instruction…
        expect(counters.heartbeat()).toBe(beat);
        // …and so the work it was in the middle of never finished.
        expect(counters.completed()).toBe(0);
      } finally {
        await scanner.close();
      }
    },
    KILL_CASE_TIMEOUT_MS,
  );

  it(
    'lets the pre-flight finish a measurement it did not have to kill',
    async () => {
      // The pre-flight's own control, and the pair to the case below: same
      // driver, same fixture, same rule shape — only the budget differs. A
      // measurement that comes back keeps the rule and completes the spin.
      const counters = spinCounters();
      const scanner = isolated(spinningWorkerData(counters.buffer), {
        probeBudgetMs: SPIN_MS * 10,
        workerUrl: SPINNING_WORKER,
      });
      const rule = regexRule('pulled/measurable', 'AAAA[0-9]{4}');
      try {
        const kept = await filterUnsafeRules([rule], fakeProbeCache(), {
          prober: scanner,
          passBudgetMs: PRE_FLIGHT_PASS_MS,
        });
        expect(kept).toEqual([rule]);
        expect(counters.completed()).toBe(1);
      } finally {
        await scanner.close();
      }
    },
    KILL_CASE_TIMEOUT_MS,
  );

  it(
    'stops every thread the pre-flight kills, not just the last one',
    async () => {
      // The scan path retires isolation after its first failure, so it can leak
      // at most one thread per scanner. The pre-flight cannot: it warns and
      // KEEPS ITERATING, so a pack whose rules each hang the battery gets a
      // thread apiece, all of them inside one pass. That is the path where a
      // missing kill costs more than one core, and it is reached before any
      // scan runs.
      const counters = spinCounters();
      const scanner = isolated(spinningWorkerData(counters.buffer), {
        probeBudgetMs: KILL_BUDGET_MS,
        workerUrl: SPINNING_WORKER,
      });
      const rules = [
        regexRule('pulled/one', 'AAAA[0-9]{4}'),
        regexRule('pulled/two', 'BBBB[0-9]{4}'),
        regexRule('pulled/three', 'CCCC[0-9]{4}'),
      ];
      try {
        const kept = await filterUnsafeRules(rules, fakeProbeCache(), {
          prober: scanner,
          passBudgetMs: PRE_FLIGHT_PASS_MS,
        });

        // Every rule was measured and every measurement had to be killed…
        expect(kept).toEqual([]);
        // …on a thread of its own, which is what makes this more than a repeat
        // of the scan case: the count is what the pack decides, not what the
        // scanner allows.
        expect(counters.entered()).toBe(rules.length);

        await wait(KILL_SETTLE_MS);
        const beat = counters.heartbeat();
        await wait(KILL_OBSERVE_MS);

        expect(counters.heartbeat()).toBe(beat);
        // Zero across all three, not "the last one stopped": a thread killed
        // early in the pass has the rest of the pass to finish its spin in.
        expect(counters.completed()).toBe(0);
      } finally {
        await scanner.close();
      }
    },
    KILL_CASE_TIMEOUT_MS,
  );
});

describe('createIsolatedScanner failure reporting', () => {
  it('reports a worker that dies before answering as a crash, not a timeout', async () => {
    const scanner = isolated(
      { verified: [], unverified: [BENIGN] },
      { budgetMs: 10_000, workerUrl: CRASHING_WORKER },
    );
    try {
      const started = performance.now();
      const outcome = await scanner.scan('anything');
      const elapsedMs = performance.now() - started;

      expect(outcome.status).toBe('unavailable');
      if (outcome.status !== 'unavailable') return;
      expect(outcome.reason).toContain('crashed');
      expect(outcome.reason).toContain('scan worker failed to load');
      // The whole point: the answer arrives when the worker dies, not when the
      // budget runs out. A parent that could not receive the worker's 'error'
      // event would sit here for the full 10s and then call it a timeout.
      expect(elapsedMs).toBeLessThan(5_000);
    } finally {
      await scanner.close();
    }
  });

  it('reports a worker that never starts as a slow start, not as a hung rule', async () => {
    // Startup has its own grace period, separate from the job's deadline. If
    // the two were one budget a cold machine would look exactly like a
    // catastrophic rule — and that misreading gets a legitimate rule
    // quarantined forever, which nothing undoes on its own.
    const scanner = isolated(
      { verified: [], unverified: [BENIGN] },
      { budgetMs: 60_000, startBudgetMs: 400, workerUrl: NEVER_READY_WORKER },
    );
    try {
      const outcome = await scanner.scan('anything');
      expect(outcome.status).toBe('unavailable');
      if (outcome.status !== 'unavailable') return;
      expect(outcome.reason).toContain('did not start');
    } finally {
      await scanner.close();
    }
  });

  it('does not charge worker startup to the job budget', async () => {
    // A budget far below a cold start: the job still succeeds, because the
    // deadline does not begin until the worker says it can take work.
    const scanner = isolated(
      { verified: [BENIGN], unverified: [] },
      { budgetMs: 250, startBudgetMs: 20_000 },
    );
    try {
      const outcome = await scanner.scan('key AKIA0123456789ABCDEF here');
      expect(outcome.status).toBe('ok');
    } finally {
      await scanner.close();
    }
  });

  it('does not respawn a worker that already died on its own', async () => {
    const starts = countWorkerStarts();
    const scanner = isolated(
      { verified: [], unverified: [BENIGN] },
      { budgetMs: 10_000, workerUrl: CRASHING_WORKER, onWorkerStart: starts.onWorkerStart },
    );
    try {
      await scanner.scan('first');
      const started = performance.now();
      const outcome = await scanner.scan('second');
      // Same verdict, without paying to start a thread that dies the same way.
      expect(outcome.status).toBe('unavailable');
      // ONE thread across both scans. The elapsed bound below only says the
      // second answer was quick, and a thread that crashes on load is quick —
      // so it would stay green while the parent rebuilt one per scan.
      expect(starts.count()).toBe(1);
      expect(performance.now() - started).toBeLessThan(1_000);
    } finally {
      await scanner.close();
    }
  });

  it('does not respawn a worker that exited on its own', async () => {
    // The quiet sibling of the crash case: this thread emits no 'error' at all,
    // only an 'exit'. Without latching that, the pre-flight — which warns and
    // CONTINUES on an unavailable prober — respawns a thread per rule and burns
    // its whole 2s pass budget inside a pass that was already doomed.
    const starts = countWorkerStarts();
    const scanner = isolated(
      { verified: [], unverified: [BENIGN] },
      { budgetMs: 10_000, workerUrl: EXITING_WORKER, onWorkerStart: starts.onWorkerStart },
    );
    try {
      const first = await scanner.scan('first');
      expect(first.status).toBe('unavailable');

      const second = await scanner.scan('second');
      expect(second.status).toBe('unavailable');
      if (second.status !== 'unavailable') return;
      // The latched wording, not a fresh 'exited before answering': that is the
      // difference between remembering and rebuilding the thread.
      expect(second.reason).toContain('crashed');
      expect(second.reason).toContain('exited before answering');
      // …and the thread count is that same difference, said without relying on
      // the wording. A pre-flight facing a pack of such rules spends its whole
      // pass budget building threads that immediately exit; one start is what
      // says it does not.
      expect(starts.count()).toBe(1);
    } finally {
      await scanner.close();
    }
  });

  it('reports a missing worker script rather than scanning unbounded', async () => {
    // An absent SIBLING of this file, not a hand-written absolute path. Both
    // name a script that does not exist, but `file:///aka-no-such-dir/…` is a
    // valid POSIX path and an invalid WINDOWS one — no drive letter — so
    // `fileURLToPath` throws inside the Worker constructor there and this case
    // silently tested URL validation on Windows and a missing file everywhere
    // else. Both reach `unavailable`, which is why the split went unnoticed
    // until the start count made the two paths distinguishable.
    const starts = countWorkerStarts();
    const scanner = isolated(
      { verified: [], unverified: [BENIGN] },
      {
        workerUrl: new URL('./helpers/absent-scan-worker.ts', import.meta.url),
        onWorkerStart: starts.onWorkerStart,
      },
    );
    try {
      const outcome = await scanner.scan('anything');
      expect(outcome.status).toBe('unavailable');
      // A script that is merely missing still costs a thread: `new Worker` does
      // not throw on one, it constructs and delivers the failure as an 'error'
      // event.
      expect(starts.count()).toBe(1);
    } finally {
      await scanner.close();
    }
  });

  it('starts nothing when the worker URL cannot be loaded at all', async () => {
    // The other half, and the branch that returns `{ error }` from
    // `ensureWorker` before any thread exists: a URL the Worker constructor
    // rejects outright. Windows used to reach this by accident, through the
    // driveless path above; nothing reached it on POSIX. Deliberate here, and
    // on every platform — the scheme is rejected before any path handling, so
    // no OS decides the outcome.
    const starts = countWorkerStarts();
    const scanner = isolated(
      { verified: [], unverified: [BENIGN] },
      {
        workerUrl: new URL('aka-not-a-worker:scan-worker.js'),
        onWorkerStart: starts.onWorkerStart,
      },
    );
    try {
      const outcome = await scanner.scan('anything');
      expect(outcome.status).toBe('unavailable');
      if (outcome.status !== 'unavailable') return;
      expect(outcome.reason).toContain('could not start the scan worker');
      expect(starts.count()).toBe(0);
    } finally {
      await scanner.close();
    }
  });

  it('answers nothing once closed', async () => {
    const scanner = isolated({ verified: [BENIGN], unverified: [] });
    await scanner.close();
    const outcome = await scanner.scan('anything');
    expect(outcome.status).toBe('unavailable');
    expect((await scanner.probe(BENIGN)).status).toBe('unavailable');
  });
});

describe('CompleteIsolatedScanOptions', () => {
  // A TYPE-level case, so it fails at `pnpm typecheck` rather than at runtime.
  // The runtime assertions are only there to give the case a body — what is
  // being pinned is that the two annotated objects below compile the way they
  // do, and one of them must not.
  //
  // This exists because the type is the guard, and the guard has a failure mode
  // that looks exactly like a fix. Two shorter spellings were tried and both
  // survive an ordinary review:
  //
  //   - `[K in keyof IsolatedScanOptions]-?: …` requires every key, but with
  //     `exactOptionalPropertyTypes` OFF — which `web-ui/tsconfig.json` sets,
  //     while still compiling `local-ops` source — `-?` also strips `undefined`
  //     from each value, so `field: undefined` stops compiling and the forwarder
  //     cannot say "take the default" at all.
  //   - `[K in keyof IsolatedScanOptions as K]: …` compiles under both settings
  //     and leaves every property OPTIONAL, so an omitted key is accepted in
  //     silence. That is the original defect wearing the fix's clothes, and no
  //     caller of the type would notice: `local-ops` would go on typechecking
  //     green with a subset, exactly as it did before any of this.
  //
  // So a case asserting only that a COMPLETE object compiles would pass on both
  // of those. The `@ts-expect-error` is the half that cannot: it fails the build
  // when the omission stops being an error, which is the only direction this can
  // silently rot in.
  it('accepts an object that names every key, undefined included', () => {
    const complete: CompleteIsolatedScanOptions = {
      workerUrl: undefined,
      budgetMs: undefined,
      probeBudgetMs: undefined,
      startBudgetMs: undefined,
      minAttributionMs: undefined,
      onWorkerStart: undefined,
    };
    // `undefined` has to survive as a value, or "take the SDK's default" is
    // inexpressible and every forwarder is forced to invent a number.
    expect(complete.budgetMs).toBeUndefined();
    // …and the completed object is still an ordinary IsolatedScanOptions, so it
    // can be handed straight to the scanner.
    const asOptions: IsolatedScanOptions = complete;
    expect(asOptions.onWorkerStart).toBeUndefined();
  });

  it('refuses an object that omits one', () => {
    // @ts-expect-error — every key is required, and omitting `onWorkerStart` is
    // the exact regression this type exists to catch. TS reports the missing
    // property against the DECLARATION rather than against any line inside the
    // literal, so the directive belongs here; placed on a property it reports as
    // unused while the real error goes through unsuppressed.
    const partial: CompleteIsolatedScanOptions = {
      workerUrl: undefined,
      budgetMs: undefined,
      probeBudgetMs: undefined,
      startBudgetMs: undefined,
      minAttributionMs: undefined,
    };
    expect(partial.workerUrl).toBeUndefined();
  });
});
