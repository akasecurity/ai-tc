import type { RuleTimingVerdict } from '@akasecurity/detections';
import { checkRuleTiming } from '@akasecurity/detections';
import type { Rule } from '@akasecurity/schema';

import type { DataGateway } from './data-gateway.ts';
import type { DiagnosticSink } from './diagnostics.ts';
import { diagnosticWriter } from './diagnostics.ts';
import { contentHashOf } from './events.ts';
import type { IsolatedProbeOutcome } from './isolated-scan.ts';
import { workClockMs } from './work-clock.ts';

// Overall wall-clock budget for one filtering pass across all not-yet-cached
// rules. Protects the hook's timeout against a pack containing many
// never-before-seen slow rules at once: once the cap is hit, every remaining
// unchecked rule is quarantined without measurement rather than continuing to
// spend time on it.
const PASS_BUDGET_MS = 2_000;

// The CPU a terminated measurement must have used for its breach to be cached. It is
// higher than the floor of a finished one, because the reading covers every other
// thread and V8's helpers are busy just after a worker loads. Measured over the
// 1000 ms deadline on an arm64 Mac: a harmless rule reads up to 12 ms, up to 33 ms
// on its slow cores; a pattern that hangs reads 1000 ms, and 244 ms with twelve such
// processes at once on the slow cores.
const TERMINATED_WORK_FLOOR_MS = 100;

// What a user runs to undo a quarantine. Named in every warning that LEFT A
// VERDICT BEHIND, because that verdict is cached forever and the stderr line is
// the only place the machine ever mentions it. A line that cached nothing must
// not carry it: `aka detections unquarantine` would find no row for that rule,
// so the one offered next step leads nowhere.
const UNQUARANTINE_HINT = 'clear it with `aka detections unquarantine`';

// The subset of DataGateway this module actually needs — narrower than the
// full port so callers (and tests) don't have to construct a complete fake
// gateway just to exercise the filter.
export type RuleProbeGateway = Pick<DataGateway, 'getRuleProbeVerdict' | 'setRuleProbeVerdict'>;

/**
 * Measures one rule somewhere it can be killed. The battery decides whether a
 * pattern is safe by driving it into backtracking, so the measurement is itself
 * an unbounded run of an untrusted pattern — see `isolated-scan.ts`.
 */
export interface RuleProber {
  probe(rule: Rule): Promise<IsolatedProbeOutcome>;
}

/**
 * The cache key for a regex rule's timing verdict: a content hash of its
 * pattern+flags only — not the whole rule — so a metadata-only change
 * (severity, category, name) doesn't invalidate a still-valid verdict, and an
 * unrelated rule with an identical pattern reuses the same verdict. Returns
 * undefined for a non-regex rule (keyword/validator rules are never checked).
 */
export function ruleProbeKey(rule: Rule): string | undefined {
  if (rule.matcher.type !== 'regex') return undefined;
  return contentHashOf(`${rule.matcher.pattern} ${rule.matcher.flags}`);
}

/**
 * Every per-rule line this module writes.
 *
 * `verb` is load-bearing rather than decorative. A rule can leave the pre-flight
 * for four reasons that want four different responses, and only ONE of them is a
 * statement about the rule at all — so only one is a "quarantine". Collapsing
 * them tells a user to fix a rule when the ruleset is fine, or to clear a
 * quarantine row that was never written.
 */
function warn(
  rule: Rule,
  verb: string,
  detail: string,
  recoverable: boolean,
  write: DiagnosticSink,
): void {
  const hint = recoverable ? ` (${UNQUARANTINE_HINT})` : '';
  write(`[aka] ${verb} rule "${rule.id}": ${detail}${hint}`);
}

/**
 * Case 1 — the battery MEASURED this rule and it failed.
 *
 * The only outcome that is evidence against the rule, and so the only one
 * allowed to say "exceeded the ReDoS timing budget". `worstMs` is always a real
 * reading here: a cached verdict carries the number that produced it, and a live
 * measurement carries its own. The non-finite case is the battery erroring out
 * rather than returning a time — still a real, if failed, attempt, so it is
 * still persisted, but it has no duration to quote and must not invent one
 * ("Infinityms" reads as a measurement rather than the absence of one).
 */
function warnQuarantined(
  rule: Rule,
  worstMs: number,
  cached: boolean,
  write: DiagnosticSink,
): void {
  warn(
    rule,
    'quarantined',
    Number.isFinite(worstMs)
      ? `regex matcher exceeded the ReDoS timing budget (${worstMs.toFixed(1)}ms); excluded from this scan.`
      : 'the timing battery failed while measuring its regex matcher; excluded from this scan.',
    cached,
    write,
  );
}

/**
 * Case 2 — the pre-flight's pass budget ran out before this rule's turn.
 *
 * Nothing was measured and nothing was cached, so the rule is neither
 * quarantined nor suspected: it was unlucky in the ordering and comes back on
 * the next pass. Says so without invoking the timing budget, and never carries
 * the unquarantine hint — there is no row to clear.
 */
function warnUnmeasured(rule: Rule, write: DiagnosticSink): void {
  warn(
    rule,
    'skipped',
    'the timing pre-flight ran out of time before this rule could be measured; ' +
      'excluded for the rest of this run, and measured again next time.',
    false,
    write,
  );
}

/**
 * Case 4 — the rule blew the wall budget while doing essentially no work.
 *
 * The rule is excluded exactly as a measured breach is: the wall bound is what
 * the hook's harness enforces, and it was genuinely blown. What is different is
 * that NOTHING is cached, so this line must not carry the unquarantine hint —
 * there is no row to clear, and sending someone to `aka detections unquarantine`
 * lands them on a list their rule is not on.
 *
 * The wording blames the machine rather than the rule, because that is what the
 * measurement says. A descheduled thread accrues elapsed time having executed
 * nothing, and a developer machine under a build or a test run is the normal
 * case rather than an edge one — quoting a timing budget here would be a false
 * accusation against a pattern that may be perfectly ordinary. Both numbers are
 * quoted precisely so the claim can be checked rather than taken on trust.
 */
function warnUncorroborated(
  rule: Rule,
  worstMs: number,
  corroboratedMs: number,
  othersMs: number,
  write: DiagnosticSink,
): void {
  // A reading above the floor gets here only when other workers may have caused it.
  const why =
    corroboratedMs >= TERMINATED_WORK_FLOOR_MS
      ? `while other timing checks or scans, running or just stopped, were busy in this process: ` +
        `they can account for ${Math.min(othersMs, corroboratedMs).toFixed(1)}ms of the ${corroboratedMs.toFixed(1)}ms of CPU ` +
        'read meanwhile, so the time cannot be pinned on the pattern'
      : `but spent only ${corroboratedMs.toFixed(1)}ms of CPU doing it, which is a busy machine ` +
        'rather than a slow pattern';
  warn(
    rule,
    'deferred',
    `its regex matcher ran past the ReDoS timing budget (${worstMs.toFixed(1)}ms) ${why}; excluded from ` +
      'this run and measured again next time, with nothing recorded against it.',
    false,
    write,
  );
}

/**
 * Case 3 — there was nowhere to measure anything.
 *
 * One line for the whole pass, and deliberately without a rule id. A missing or
 * unstartable worker is a property of the INSTALL: it excludes every
 * pulled/custom regex rule on the machine from every scan until the install is
 * repaired, so it is one fact rather than N facts about rules. Naming a rule
 * here is what sends someone to inspect a ruleset that is fine, and the fix —
 * reinstalling — is one they would never reach from a per-rule timing line.
 *
 * It does not claim a span, which is the mistake `guarded-scan.ts` needs its
 * `degradeScope` parameter to avoid. The pre-flight runs ONCE per process, and a
 * hook scans many fields in that process, so "this scan" would be wrong for
 * every caller — and understating a whole-category gap as momentary is what
 * talks a reader out of the reinstall this line just asked for. What is true
 * without qualification is that nothing was cached, so repairing the install is
 * the whole fix.
 */
function warnUnmeasurable(reason: string, count: number, write: DiagnosticSink): void {
  write(
    `[aka] ${String(count)} pulled/custom-pack rule(s) could not be time-checked: ${reason}. ` +
      'That is a problem with this install, not with the rules — until it is fixed they are ' +
      'excluded from every scan on this machine. Nothing was quarantined, so reinstalling AKA ' +
      'brings them straight back.',
  );
}

/**
 * Records a rule as quarantined outside the probe battery — for a rule the
 * battery cleared that then blew the hard runtime bound on real text
 * (`guarded-scan.ts`). The verdict shares the battery's cache, so the next hook
 * process drops the rule before it ever reaches a scan.
 *
 * Best-effort on the write, reported either way: this runs on a recovery path,
 * and a store error here must not cost the caller its scan on top of the hang
 * it just absorbed. A non-regex rule has no probe key and so cannot be
 * cached; it is still reported, because the caller saw it hang. The line goes
 * to `diagnostics` when given, and to stderr otherwise; a throw from
 * `diagnostics` is dropped.
 */
export async function quarantineRule(
  gateway: Pick<RuleProbeGateway, 'setRuleProbeVerdict'>,
  rule: Rule,
  worstMs: number,
  detail: string,
  diagnostics?: DiagnosticSink,
): Promise<void> {
  const key = ruleProbeKey(rule);
  let cached = false;
  if (key !== undefined) {
    try {
      await gateway.setRuleProbeVerdict(key, 'quarantined', worstMs);
      cached = true;
    } catch {
      // The verdict did not stick, so the next process re-measures this rule
      // and may hang on it once more. Better than losing this scan too.
    }
  }
  warn(rule, 'quarantined', detail, cached, diagnosticWriter(diagnostics));
}

/**
 * Filters `rules` down to those whose regex matcher is verified safe against
 * the adversarial probe battery — the runtime gate for rules that arrive from
 * a pulled or custom pack (bundled rules are gated by the CI battery instead
 * and should never be passed here). A regex rule's verdict is measured at
 * most once, ever, and cached via `gateway`; a rule that exceeds the timing
 * budget is excluded from the result and logged to stderr, never silently
 * dropped. Non-regex rules (keyword, validator) pass through unchecked.
 *
 * `opts.prober` is where the measurement runs. The battery works by making the
 * rule's own pattern backtrack, so measuring a pattern that never returns hangs
 * whatever thread does it — the plugin runtime always supplies a prober that
 * can be killed. Without one the measurement falls back to this thread, which
 * has no upper bound; that path is for callers that already control the rules
 * they pass (tests, tooling), never for a pulled pack.
 *
 * `opts.diagnostics` receives each line in place of stderr; a throw from it is
 * dropped.
 *
 * `opts.onSkipped` is called for each rule left out of this pass with no verdict
 * stored. A rule whose quarantine is stored is not one of them.
 */
export async function filterUnsafeRules(
  rules: Rule[],
  gateway: RuleProbeGateway,
  // `| undefined` explicitly: under exactOptionalPropertyTypes a caller
  // forwarding its own optional seam would otherwise have to strip the key.
  opts?: {
    passBudgetMs?: number | undefined;
    prober?: RuleProber | undefined;
    diagnostics?: DiagnosticSink | undefined;
    onSkipped?: ((rule: Rule) => void) | undefined;
  },
): Promise<Rule[]> {
  const passBudgetMs = opts?.passBudgetMs ?? PASS_BUDGET_MS;
  const prober = opts?.prober;
  const onSkipped = opts?.onSkipped;
  const write = diagnosticWriter(opts?.diagnostics);
  const passStart = performance.now();
  const safe: Rule[] = [];
  // Case 3 is one fact about the install rather than N facts about rules, so it
  // is counted here and reported once at the end of the pass. Keyed by reason:
  // a pass normally sees only one (the scanner latches a dead worker and every
  // later probe returns the same answer), but two distinct reasons are two
  // distinct faults and merging them would name neither.
  const unmeasurable = new Map<string, number>();

  // Buffered, so the flush has to survive an abandoned pass as well as a
  // completed one. Every failure inside the loop is caught except the prober's
  // own rejection, and dropping the buffer there would lose the one accurate
  // account of a broken install — the exact silence this reporting exists to
  // break. Cheaper to guarantee than to reason about per caller.
  try {
    for (const rule of rules) {
      const key = ruleProbeKey(rule);
      if (key === undefined) {
        safe.push(rule);
        continue;
      }

      let cached;
      try {
        cached = await gateway.getRuleProbeVerdict(key);
      } catch {
        // A cache-read failure (e.g. a transient store error) is treated as a
        // cache miss: fall through to measuring the rule fresh rather than
        // letting the error propagate out and abort the entire scan.
        cached = undefined;
      }
      if (cached) {
        if (cached.verdict === 'safe') safe.push(rule);
        else warnQuarantined(rule, cached.worstProbeMs, true, write);
        continue;
      }

      if (performance.now() - passStart >= passBudgetMs) {
        // The pass budget ran out before this rule could be measured at all —
        // exclude it from this pass, but do NOT persist a verdict: caching
        // 'quarantined' here would permanently quarantine a rule that was
        // never actually timed, just because it was unlucky enough to be late
        // in the list on a slow or cold-cache pass.
        warnUnmeasured(rule, write);
        onSkipped?.(rule);
        continue;
      }

      let verdict: RuleTimingVerdict;
      let worstMs: number;
      // The work reading behind the verdict, so the `deferred` line can quote it
      // rather than assert it.
      let corroboratedMs = 0;
      // An estimate, not an upper limit, of how much of that reading other scan workers
      // of this process used.
      let othersMs = 0;
      if (prober) {
        const outcome = await prober.probe(rule);
        if (outcome.status === 'unavailable') {
          // Nowhere safe to measure it. Exclude without persisting — the rule was
          // never timed, and running it here to find out is the unbounded call
          // the prober exists to replace. The prober's own reason is the ONE
          // accurate diagnosis of this failure anywhere in the process, so carry
          // it rather than collapsing it into a timing message; reported once for
          // the whole pass, below.
          unmeasurable.set(outcome.reason, (unmeasurable.get(outcome.reason) ?? 0) + 1);
          onSkipped?.(rule);
          continue;
        }
        // A measurement that had to be TERMINATED is persisted when the thread was
        // working. Measuring a rule means driving its own pattern into
        // backtracking, so a pulled rule that hangs the battery is the ordinary
        // case on this path rather than an exotic one, and this is the only
        // verdict that converges it. Withhold the row and every later process
        // pays the same deadline to learn the same thing, for ever.
        //
        // `ISOLATED_PROBE_BUDGET_MS` is a WALL deadline, so on its own it cannot
        // tell "never came back" from "was not scheduled for a second". The CPU
        // used meanwhile can, and what other scan workers cannot account for has to
        // pass a floor of its own. Where Node cannot report it, the row is written: a
        // rule that hangs is far more common than a stall that long.
        if (outcome.status === 'ok') {
          ({ verdict, worstMs, corroboratedMs } = outcome);
        } else {
          const { workMs } = outcome;
          worstMs = outcome.elapsedMs;
          corroboratedMs = workMs ?? 0;
          othersMs = outcome.othersMs ?? 0;
          verdict =
            workMs === undefined || workMs - othersMs >= TERMINATED_WORK_FLOOR_MS
              ? 'over-budget'
              : 'uncorroborated';
        }
      } else {
        try {
          ({ verdict, worstMs, corroboratedMs } = checkRuleTiming(rule, workClockMs));
        } catch {
          // The measurement itself failed (unexpected error inside the probe
          // battery). This IS a real, if failed, measurement attempt — unlike
          // the budget-exhausted case above — so quarantine and persist it,
          // rather than letting the exception escape and skip the whole scan.
          verdict = 'over-budget';
          worstMs = Number.POSITIVE_INFINITY;
        }
      }

      if (verdict === 'uncorroborated') {
        // Over the wall budget while almost nothing executed. That is evidence
        // about the MACHINE, not about the rule, so the rule is excluded from
        // this run — the wall bound is what the harness enforces and it was
        // genuinely blown — and NOTHING is cached. Caching here is the whole
        // defect: the verdict is permanent, nothing re-measures, and the rule the
        // user installed is disabled for every later process because one moment
        // on a busy machine looked like backtracking.
        warnUncorroborated(rule, worstMs, corroboratedMs, othersMs, write);
        onSkipped?.(rule);
        continue;
      }

      const isSafe = verdict === 'safe';
      let persisted = false;
      try {
        await gateway.setRuleProbeVerdict(key, isSafe ? 'safe' : 'quarantined', worstMs);
        persisted = true;
      } catch {
        // Losing the verdict only costs a re-measurement next process, never a
        // wrong decision now — the verdict for THIS pass is already in hand.
      }
      if (isSafe) {
        safe.push(rule);
        continue;
      }
      warnQuarantined(rule, worstMs, persisted, write);
      if (!persisted) onSkipped?.(rule);
    }
  } finally {
    for (const [reason, count] of unmeasurable) warnUnmeasurable(reason, count, write);
  }

  return safe;
}
