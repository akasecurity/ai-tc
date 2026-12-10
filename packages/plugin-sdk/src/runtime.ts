import { createHash, randomUUID } from 'node:crypto';

import type { MatchResult, ScanContext } from '@akasecurity/detections';
import { getLoadedRules, maskMatch, redact, withVariableNames } from '@akasecurity/detections';
import type {
  ActionTaken,
  AllowRuleBundleEntry,
  DetectedFindingWithKey,
  EventMetadata,
  ExceptedHit,
  ExceptionBundleEntry,
  PolicyScriptContext,
  PolicyScriptDecision,
  Rule,
  SourceTool,
  Span,
  WorkspaceSettings,
} from '@akasecurity/schema';
import {
  builtinPolicyToAction,
  CANONICAL_GRANT_RULES,
  Harness,
  harnessFromTool,
  isActionAtLeast,
  isRepoShapedScopeKey,
  POLICY_SCRIPT_LIMITS,
  strongerAction,
  strongerRedactFallback,
} from '@akasecurity/schema';

import { conditionsMatch, matchAllowRules } from './allow-rule-match.ts';
import type { AtRestVault } from './at-rest-vault.ts';
import { composeAtRestContent, isScanVaultable } from './at-rest-vault.ts';
import type { DataGateway } from './data-gateway.ts';
import type { DiagnosticSink } from './diagnostics.ts';
import { buildIngestEvent, contentHashOf } from './events.ts';
import { createFindingLocator, evidenceLookup } from './finding-context.ts';
import { computeFindingKey } from './finding-key.ts';
import type { FingerprintKey } from './fingerprint.ts';
import {
  fingerprintValue,
  grantFingerprint,
  loadOrCreateFingerprintKey,
  readFingerprintKey,
} from './fingerprint.ts';
import { cutForForward, reviewCandidatesOf } from './forward-cut.ts';
import type { GuardedScanDependencies, GuardedScanner } from './guarded-scan.ts';
import { createGuardedScanner } from './guarded-scan.ts';
import type {
  IsolatedScanner,
  IsolatedScannerFactory,
  IsolatedScanOptions,
} from './isolated-scan.ts';
import { buildIsolatedScanner, createIsolatedScanner } from './isolated-scan.ts';
import { bundledMaskingRules } from './mask.ts';
import { dropShieldedFindings, shieldPointers } from './pointer-shield.ts';
import type { PolicyResolver } from './policy-resolver.ts';
import { createPolicyResolver, lowerFabricatedBlock } from './policy-resolver.ts';
import type { PolicyScriptOptions, PolicyScripts, ScriptAnswer } from './policy-scripts/index.ts';
import { clampAction, loadPolicyScripts, openScriptHealth } from './policy-scripts/index.ts';
import { safeMaskedMatch } from './raw-egress.ts';
import { registerBundledPacks } from './rule-packs.ts';
import { filterUnsafeRules, ruleProbeKey } from './rule-quarantine.ts';
import type { BlockedDetectionRef, CaptureInput, CaptureResult } from './types.ts';

// Global handling-mode ceiling: when true, settings.policy === 'warn' caps
// every block/redact decision down to warn. Disabled — per-category policy
// rows are the sole authority over block/redact/warn/log.
const ENFORCEMENT_CEILING_ENABLED = false as boolean;

/**
 * The legacy global ceiling, as a pure function of the three things that decide
 * it: 'warn' handling mode floors block/redact to warn, and leaves every other
 * action alone.
 *
 * `enabled` is a PARAMETER rather than a read of ENFORCEMENT_CEILING_ENABLED,
 * so the capped branch can be driven while the flag itself ships at false.
 * Without that seam the whole path is dormant and unexecuted, and the first
 * thing to run it would be the flag flip.
 */
export function applyEnforcementCeiling(
  action: ActionTaken,
  policyMode: WorkspaceSettings['policy'],
  enabled: boolean,
): ActionTaken {
  if (!enabled || policyMode !== 'warn') return action;
  return action === 'block' || action === 'redact' ? 'warn' : action;
}

/**
 * A resolved action, degraded for a field the host cannot rewrite and then
 * capped by the ceiling — in that ORDER, which is the whole property.
 *
 * The degradation runs FIRST so the ceiling reads the degraded action: a
 * fallback of 'block' is capped exactly as a policy of 'block' is, and an
 * inability to redact cannot buy more enforcement than the mode allows.
 * Composed here rather than inline in `actionForFinding` because that ordering
 * is what a test has to reach; calling `applyEnforcementCeiling` alone cannot
 * see it, so an early return that skipped the cap would still pass.
 */
export function resolveEnforcedAction(
  action: ActionTaken,
  opts: {
    policyMode: WorkspaceSettings['policy'];
    redactFallback: WorkspaceSettings['redactFallback'];
    rewritable: boolean;
    ceilingEnabled: boolean;
  },
): ActionTaken {
  const degraded =
    !opts.rewritable && action === 'redact' ? builtinPolicyToAction(opts.redactFallback) : action;
  return applyEnforcementCeiling(degraded, opts.policyMode, opts.ceilingEnabled);
}

/**
 * Start of an added-latency measurement, or `undefined` if the clock could not
 * be read. `performance.now()` is monotonic — a wall clock stepped by NTP mid-
 * capture can run backwards and produce a negative duration, which would drag a
 * percentile down exactly the way a fabricated zero would.
 *
 * Never throws: an unreadable clock costs the row its measurement and nothing
 * else. That is the whole reason the pair returns `undefined` rather than 0 —
 * a fail-open path must degrade to "not measured", never to "took no time".
 */
function startTiming(): number | undefined {
  try {
    return performance.now();
  } catch {
    return undefined;
  }
}

/**
 * Whole milliseconds since `startedAt`, or `undefined` when there is nothing
 * honest to report — no start reading, an unreadable clock now, or a
 * non-finite/negative difference. Rounded because the column and the contract
 * are integer milliseconds; a sub-millisecond capture therefore reports 0,
 * which is a real measurement of a real capture and not the absence of one.
 */
function elapsedMs(startedAt: number | undefined): number | undefined {
  if (startedAt === undefined) return undefined;
  try {
    const delta = performance.now() - startedAt;
    if (!Number.isFinite(delta) || delta < 0) return undefined;
    return Math.round(delta);
  } catch {
    return undefined;
  }
}

// The capture facts detection-exception conditions are ANDed against, and the
// provenance stamped onto blocked-detections ledger rows. `capture()` fills it
// from the CaptureInput; `processText()` has none (a conditioned grant can
// therefore never match there — fail secure, not a bug).
interface ExceptionEvalContext {
  sourceTool?: SourceTool | undefined;
  metadata?: EventMetadata | undefined;
  // The repository identity a `repo` condition is compared with: the capture's
  // `repoKey`, else its `scopeKey`.
  repoKey?: string | undefined;
  // Grant ids whose use was ALREADY spent by this same capture's pointer
  // crossing. A matching entry suppresses without consuming and without the
  // budget re-check — the budget was spent by the crossing that revealed the
  // value now being scanned, and charging it twice would re-tokenize the very
  // value the grant just revealed.
  preAuthorizedGrantIds?: readonly string[] | undefined;
}

// A grant is active while unexpired and under its use budget. The bundle's
// useCount is a snapshot (cheap pre-filter); gateway.consumeException re-checks
// atomically against the store, which is what actually claims the use.
function entryIsActive(entry: ExceptionBundleEntry, now: number): boolean {
  if (entry.expiresAt !== null && Date.parse(entry.expiresAt) <= now) return false;
  if (entry.maxUses !== null && entry.useCount >= entry.maxUses) return false;
  return true;
}

/**
 * Opt-in hard bound on scanning a LARGE field, for a caller that answers to a
 * host timeout: every hook. Without it a field of any size is scanned
 * in-process, and an in-process scan cannot be interrupted — so a field large
 * enough to keep the bundled rules busy past the host's timeout is a hook the
 * host kills, and a killed hook lets the whole call through unscanned.
 *
 * With it, a field of `thresholdChars` or more is scanned in a worker under
 * `budgetMs` (see `GuardedScanner.scanBounded`), and a scan that cannot finish
 * there is REFUSED: the decision is 'block' with `scanIncomplete` set. A field
 * below the threshold takes the in-process path exactly as before and builds no
 * worker, so the fast path stays free for the prompts and tool fields that make
 * up nearly all traffic.
 *
 * Callers that answer to no host timeout — the worktree scan, the transcript
 * backfill, the dashboard — leave it unset and keep the in-process scan.
 */
export interface LargeInputScanOptions {
  /** Fields at least this long (UTF-16 code units, i.e. `text.length`) take the bounded path. */
  thresholdChars: number;
  /** How long one bounded scan may run once its worker is up. */
  budgetMs: number;
  /** How long to wait for the worker to start, when a scan has to start it. */
  startBudgetMs: number;
  /**
   * What is left of the caller's whole time, in milliseconds, read once per
   * bounded scan. Both budgets above are clipped to it, which is what stops
   * several large fields in one hook from adding up past the host's timeout.
   * Zero or less refuses the field without starting a worker; so does a value
   * that is not a number, or a callback that throws — a limit nobody can read
   * is treated as spent. Omitted, each scan has its own budgets and nothing
   * more.
   */
  remainingMs?: (() => number) | undefined;
  /**
   * Whether the caller refuses a field that comes back with `scanIncomplete`.
   * The capture result is the same either way; this decides only whether the
   * SDK writes its stderr line saying the field was refused. A hook with no
   * channel to stop the text it observes passes `false` and reports the field
   * as unscanned itself, so the SDK says nothing. Omitted, the line is written.
   */
  refuses?: boolean | undefined;
}

/**
 * The defaults a hook passes as `largeInput`, before its own `remainingMs`.
 *
 * The threshold sits where the bundled rules stop being cheap enough to run
 * unbounded: an ordinary field below it scans in-process in a few milliseconds
 * at worst, so nothing that common pays for a worker. The scan budget leaves
 * ~4x headroom over the slowest ordinary scan measured at the per-leaf cap. The
 * start budget is far below `ISOLATED_START_BUDGET_MS` because here a slow
 * start costs one refused field rather than a rule quarantined forever, and
 * because it is spent from the hook's own time.
 */
export const LARGE_INPUT_THRESHOLD_CHARS = 32_768;
export const LARGE_INPUT_SCAN_BUDGET_MS = 2_000;
export const LARGE_INPUT_START_BUDGET_MS = 1_500;

export interface PluginRuntimeOptions {
  dataDir?: string | undefined;
  scanIsolation?: IsolatedScanOptions | undefined;
  largeInput?: LargeInputScanOptions | undefined;
  // Rule ids whose findings resolve to `block` for this runtime, whatever the
  // policy says, and then pass through the same degrade-then-cap step as any
  // resolved action. A finding the user excepted still resolves to `allow`.
  blockRules?: ReadonlySet<string> | undefined;
  // Builds every isolated scanner this runtime uses: the timing pre-flight's
  // prober, and the scanners behind a ruleset with a pulled or custom-pack
  // regex rule. Each is passed `scanIsolation`. A throw from it reads as an
  // unavailable scanner. Omitted, `createIsolatedScanner`. It does not reach
  // the scanner `createSecretSpanScanner` builds.
  isolatedScanner?: IsolatedScannerFactory | undefined;
  // Receives each diagnostic line this runtime writes, without its trailing
  // newline, in place of stderr. Omitted, the lines go to stderr. The lines of
  // the scanner `createSecretSpanScanner` builds still go to stderr.
  diagnostics?: DiagnosticSink | undefined;
  // Signed policy scripts: the keys their signatures are checked against, and the sandbox that runs
  // them. Omitted, a bundle's scripts are ignored and nothing is recorded for them.
  policyScripts?: PolicyScriptOptions | undefined;
}

// The remaining time a bounded scan may spend, or undefined for no caller limit.
// A callback that throws or answers with something other than a number reads as
// spent: refusing the field is the outcome the caller opted into, and an
// unreadable limit must not become no limit at all.
function readRemainingMs(largeInput: LargeInputScanOptions): number | undefined {
  const read = largeInput.remainingMs;
  if (read === undefined) return undefined;
  try {
    const remaining: unknown = read();
    return typeof remaining !== 'number' || Number.isNaN(remaining) ? 0 : remaining;
  } catch {
    return 0;
  }
}

// The stronger of two floors, either of which may be absent.
function strongestOf(
  a: ActionTaken | undefined,
  b: ActionTaken | undefined,
): ActionTaken | undefined {
  if (a === undefined || b === undefined) return a ?? b;
  return strongerAction(a, b);
}

// A process that runs many hooks can keep ONE scanner across the runtimes it
// creates, so a ruleset with a worker behind it starts that worker once rather
// than for every hook. Off by default: a hook process exits with its runtime.
let keepScanners = false;
let keptScanner: {
  readonly key: string;
  readonly gateway: DataGateway;
  readonly isolatedScanner: IsolatedScannerFactory | undefined;
  readonly scanIsolation: IsolatedScanOptions | undefined;
  readonly diagnostics: DiagnosticSink | undefined;
  readonly scanner: GuardedScanner;
} | null = null;

// Every key, so an option added to IsolatedScanOptions cannot be left out of
// the comparison that decides whether a kept scanner was built under it.
const SCAN_ISOLATION_KEYS = {
  budgetMs: true,
  probeBudgetMs: true,
  startBudgetMs: true,
  minAttributionMs: true,
  workerUrl: true,
  onWorkerStart: true,
} satisfies Record<keyof IsolatedScanOptions, true>;

// By value, since a hook builds its options afresh for each runtime.
function sameScanIsolation(
  kept: IsolatedScanOptions | undefined,
  given: IsolatedScanOptions | undefined,
): boolean {
  return (Object.keys(SCAN_ISOLATION_KEYS) as (keyof IsolatedScanOptions)[]).every((key) => {
    const a = kept?.[key];
    const b = given?.[key];
    return a instanceof URL && b instanceof URL ? a.href === b.href : a === b;
  });
}

async function releaseKeptScanner(): Promise<void> {
  const kept = keptScanner;
  keptScanner = null;
  try {
    await kept?.scanner.close();
  } catch {
    // A worker that will not shut down cleanly is gone with the process.
  }
}

/** Keeps (or stops keeping) one scanner across runtimes; turning it off closes the kept one. */
export async function reuseScanners(on: boolean): Promise<void> {
  keepScanners = on;
  if (!on) await releaseKeptScanner();
}

// registerBundledPacks() parses + validates every bundled rule JSON. A hook runs
// in its own process, so it would happen once there regardless — but tests build
// many runtimes in one process. Gate it on a module flag so the parse cost is
// paid once and later createPluginRuntime calls are free.
let bundlesPacked = false;

/**
 * The hook-path runtime, built over a {@link DataGateway} rather than a
 * concrete store — `@akasecurity/plugin-runtime` resolves the gateway from
 * PluginConfig. Detection runs in-process; the ruleset and policies are PULLED
 * via `gateway.getPolicyBundle()` on first use: the runtime detects with the
 * bundled packs PLUS the bundle's rules, and resolves enforcement actions from
 * the bundle's policies (falling back to DEFAULT_ACTIONS for any category
 * without an explicit policy).
 *
 * Masking happens here (not in the data layer): `capture` turns raw matches into
 * already-masked DetectedFinding[] before handing them to the gateway, so no
 * FINDING row ever carries a raw value. The event's stored content is a
 * separate question with a different answer — it mirrors what actually crossed,
 * masking only the spans whose own action was redact or stronger (see
 * `storedContent` below). Every method is async and fully fail-open. The caller
 * owns the gateway's lifetime and must `await close()`.
 *
 * Detection exceptions: between scan and the action collapse, findings whose
 * resolved action is block/redact are matched against the bundle's exception
 * entries by (ruleId, keyed identity fingerprint of the raw match, invisible padding removed). A matched +
 * consumed grant downgrades those findings to 'allow'. This step — unlike the
 * rest of the runtime — fails SECURE: any doubt (missing dataDir, bad key file,
 * consume error) means no exception applies and enforcement proceeds; the
 * surrounding fail-open catch still protects the session. `opts.dataDir` is
 * where the fingerprint key lives; without it, exception evaluation and the
 * blocked-detections bookkeeping are skipped entirely.
 */
export function createPluginRuntime(
  gateway: DataGateway,
  settings: WorkspaceSettings,
  opts?: PluginRuntimeOptions,
): PluginRuntime {
  if (!bundlesPacked) {
    registerBundledPacks();
    bundlesPacked = true;
  }
  const policyMode = settings.policy;
  // What a resolved `redact` degrades to on a field the host cannot rewrite.
  //
  // A `let`, and rebuilt in ensureInitialized beside the resolver and the
  // bundle exceptions: an attached machine's organization can carry its own
  // value on the policy bundle, merged RAISE-ONLY against this one. Seeded from
  // the device's setting so a runtime that somehow enforces before initialising
  // uses the local answer rather than none.
  let redactFallback = settings.redactFallback;
  const dataDir = opts?.dataDir;
  const largeInput = opts?.largeInput;
  const blockRules = opts?.blockRules;
  const isolatedScanner = opts?.isolatedScanner;
  const diagnostics = opts?.diagnostics;
  const scanDependencies: GuardedScanDependencies = { isolatedScanner, diagnostics };
  let rules: Rule[] = [];
  // Whether each rule's match is code or a value, over the effective ruleset —
  // rebuilt only when that ruleset is.
  let evidenceOf = evidenceLookup(rules);
  let nameOf = new Map<string, string>();
  // Runs the scan under a hard wall-clock bound when the ruleset carries any
  // pulled/custom-pack rule, and in-process otherwise. Built once the ruleset
  // is known (see ensureInitialized).
  let scanner: GuardedScanner | undefined;
  let bundleExceptions: ExceptionBundleEntry[] = [];
  let bundleAllowRules: AllowRuleBundleEntry[] = [];
  let policyScripts: PolicyScripts | undefined;
  let lockedCategories: ReadonlySet<string> = new Set();
  // What this machine holds on its own, which a script may not lower below. `undefined` is a floor
  // that could not be read, and then nothing may be lowered at all.
  let localFloor: PolicyResolver | null | undefined;
  // What each finding's enforcing script, or its fallback, made of the fixed action. Set before
  // exceptions are read, so everything after it resolves the same action.
  const scriptOutcomes = new WeakMap<MatchResult, ActionTaken>();
  let initialized = false;
  // The bundle's enforcement decisions, read through the one shared resolver
  // (see policy-resolver.ts) and rebuilt wholesale in ensureInitialized, so a
  // re-initialised runtime cannot inherit a stale index from a previous bundle.
  // Seeded over an empty bundle rather than left undefined: a lookup that
  // somehow precedes initialisation then falls to the per-category default
  // through the SAME code path, instead of a second fallback written here.
  let resolver: PolicyResolver = createPolicyResolver({
    version: '',
    policies: [],
    customKeywords: [],
    fetchedAt: '',
  });

  // The floor the machine holds on its own: null where the gateway merges nothing over it, and
  // undefined where it should have one and could not give it.
  async function readLocalFloor(): Promise<PolicyResolver | null | undefined> {
    if (opts?.policyScripts === undefined || gateway.getLocalPolicyBundle === undefined)
      return null;
    try {
      return createPolicyResolver(await gateway.getLocalPolicyBundle());
    } catch {
      return undefined;
    }
  }

  // The scanner for this ruleset: new, or the kept one when this process keeps
  // scanners and the ruleset, the gateway, the scanner factory, the scan options,
  // the diagnostics sink and the scanner's health are all as they were. Only a ruleset with a
  // pulled or custom-pack regex rule has a worker behind its scanner, which is
  // what makes keeping one worthwhile.
  async function scannerFor(verified: Rule[], unverified: Rule[]): Promise<GuardedScanner> {
    if (!keepScanners) {
      return createGuardedScanner(
        { verified, unverified },
        gateway,
        opts?.scanIsolation,
        scanDependencies,
      );
    }
    const key = createHash('sha256')
      .update(JSON.stringify([verified, unverified]))
      .digest('hex');
    if (
      keptScanner !== null &&
      keptScanner.key === key &&
      keptScanner.gateway === gateway &&
      keptScanner.isolatedScanner === isolatedScanner &&
      sameScanIsolation(keptScanner.scanIsolation, opts?.scanIsolation) &&
      keptScanner.diagnostics === diagnostics &&
      !keptScanner.scanner.degraded()
    ) {
      return keptScanner.scanner;
    }
    await releaseKeptScanner();
    const created = createGuardedScanner(
      { verified, unverified },
      gateway,
      opts?.scanIsolation,
      scanDependencies,
    );
    keptScanner = {
      key,
      gateway,
      isolatedScanner,
      scanIsolation: opts?.scanIsolation === undefined ? undefined : { ...opts.scanIsolation },
      diagnostics,
      scanner: created,
    };
    return created;
  }

  // Pull the policy bundle once per runtime: cache its policies for action
  // resolution and compose the effective ruleset. When the bundle marks its
  // rules COMPLETE (the user's installed snapshot — enabled packs only), they
  // replace the compiled-in bundled packs entirely, so pack updates and the
  // enable/disable toggle genuinely gate what runs. Otherwise (older caches,
  // or the fail-open fallback) keep the historical composition: bundled packs
  // + pulled rules.
  async function ensureInitialized(): Promise<void> {
    if (initialized) return;
    const bundle = await gateway.getPolicyBundle();
    resolver = createPolicyResolver(bundle);
    // The compiled-in bundled packs are already proven safe by the CI
    // adversarial battery on every commit, so they bypass the runtime timing
    // gate entirely — whether they arrive via getLoadedRules() or because the
    // installed snapshot that delivered bundle.rules IS those same bundled
    // packs. Re-checking them at runtime would let a cold-cache pass budget
    // quarantine a legitimate rule (e.g. a secret matcher) on slow hardware,
    // silently disabling detection. Only genuinely pulled/custom-pack rules —
    // those whose probe key is not among the bundled set — reach the gate.
    const bundledProbeKeys = new Set(
      getLoadedRules()
        .map(ruleProbeKey)
        .filter((key): key is string => key !== undefined),
    );
    const incoming = bundle.rules ?? [];
    const ciVerified = incoming.filter((rule) => {
      const key = ruleProbeKey(rule);
      return key !== undefined && bundledProbeKeys.has(key);
    });
    const needsGate = incoming.filter((rule) => !ciVerified.includes(rule));
    // The timing battery decides whether a pattern is safe by driving it into
    // backtracking, so measuring a rule is itself a way to hang on it — the
    // measurement runs on a thread that can be killed, never on this one.
    // Built on first use, so a machine whose verdicts are all cached (the
    // steady state) starts no thread for the gate at all.
    let prober: IsolatedScanner | undefined;
    const gated = await filterUnsafeRules(needsGate, gateway, {
      prober: {
        probe: async (rule) => {
          prober ??= buildIsolatedScanner(
            isolatedScanner ?? createIsolatedScanner,
            { verified: [], unverified: [] },
            opts?.scanIsolation,
          );
          // Built through `buildIsolatedScanner`, neither the probe nor the close
          // can throw or reject. Either would leave the runtime uninitialised,
          // and every later scan would fail open with no line saying why.
          return prober.probe(rule);
        },
      },
      diagnostics,
    });
    await prober?.close();
    // A rule that clears the timing gate has an EMPIRICAL verdict behind it: it
    // beat one fixed probe battery, which a pattern written against that battery
    // can do while still backtracking forever on real text. So the scan itself
    // runs under a hard, engine-level bound whenever such a rule is in play —
    // and in-process at no added cost when none is (see guarded-scan.ts).
    //
    // Only a REGEX matcher can run without an upper bound. A keyword matcher
    // compiles one fully-escaped literal per keyword, which cannot backtrack
    // whatever the pack author wrote, so a pulled keyword rule runs in-process
    // like a bundled one — a keyword-only custom pack starts no worker at all.
    const verified: Rule[] = bundle.rulesComplete
      ? [...ciVerified]
      : [...getLoadedRules(), ...ciVerified];
    const unverified: Rule[] = [];
    for (const rule of gated) {
      if (rule.matcher.type === 'regex') unverified.push(rule);
      else verified.push(rule);
    }
    rules = [...verified, ...unverified];
    evidenceOf = evidenceLookup(rules);
    nameOf = new Map(rules.map((rule) => [rule.id, rule.name]));
    scanner = await scannerFor(verified, unverified);
    bundleExceptions = bundle.exceptions ?? [];
    bundleAllowRules = bundle.allowRules ?? [];
    lockedCategories = new Set(bundle.lockedCategories ?? []);
    localFloor = await readLocalFloor();
    policyScripts =
      opts?.policyScripts === undefined
        ? undefined
        : loadPolicyScripts(bundle, {
            ...opts.policyScripts,
            health: opts.policyScripts.health ?? openScriptHealth(dataDir),
          });
    // Raise-only, over the one enforcement ladder: an organization can tighten
    // what happens where masking is impossible and can never loosen it. Absent
    // on the bundle leaves the device's own setting in force.
    //
    // THREE sources can decide this value, and `redactFallback` is the first
    // field where they meet: the user's own settings, an ADMINISTRATOR's
    // managed overlay, and the control-plane bundle. It is the only member of
    // both `ManagedSettingKey` and `PolicyBundle` — every other bundle field
    // sits outside the administrative vocabulary, so no precedence question
    // existed before it.
    //
    // `settings.redactFallback` on the left is therefore already post-overlay:
    // an administrator's pin arrives here indistinguishable from a value the
    // user chose. A LOCK on that pin does not constrain this merge, and that is
    // deliberate rather than an oversight — a lock's stated contract is which
    // fields the USER may not change, and the control plane is not the user.
    // Both sources belong to the same organization, and the merge can only
    // tighten, so the administrator's floor is never lowered; it can be raised
    // by their own deployment. Say so here rather than leaving an operator to
    // discover that a locked `warn` enforces as `block`.
    redactFallback = strongerRedactFallback(settings.redactFallback, bundle.redactFallback);
    initialized = true;
  }

  // The fingerprint key, resolved lazily at most once per runtime (a hook is a
  // short-lived process). undefined = not tried yet; null = unavailable —
  // no dataDir, or a corrupt/unreadable key file, which fails SECURE (no
  // exceptions applied, no ledger rows) rather than minting a replacement key.
  let cachedKey: FingerprintKey | null | undefined;

  // For exception EVALUATION: strictly read-only. A bundle that carries grants
  // implies the key already exists (grants cannot be created without it), so
  // evaluation never mints — a deleted or corrupt key file fails SECURE (no
  // grant applies), never gets silently replaced.
  function keyForEvaluation(): FingerprintKey | null {
    if (cachedKey === undefined) {
      try {
        cachedKey = dataDir ? readFingerprintKey(dataDir) : null;
      } catch {
        cachedKey = null;
      }
    }
    return cachedKey;
  }

  // For the blocked-detections ledger: MAY mint on first use. The first
  // block/redact is the moment the exception feature becomes relevant — a user
  // who never trips enforcement keeps a zero key footprint, while the first
  // block mints the key so its ledger row is approvable. Corruption still
  // fails secure (loadOrCreate throws on corrupt; only absence mints), and a
  // null from a prior read-only miss is upgraded here since absence — not
  // corruption — is the only way that null arises with a dataDir present.
  function keyForLedger(): FingerprintKey | null {
    if (cachedKey === undefined || cachedKey === null) {
      try {
        cachedKey = dataDir ? loadOrCreateFingerprintKey(dataDir) : null;
      } catch {
        cachedKey = null;
      }
    }
    return cachedKey;
  }

  // Rule-over-category-over-default resolution, from the bundle the runtime
  // pulled. The rule itself lives in policy-resolver.ts so the vault glue and
  // the at-rest mask read the same bundle the same way.
  function resolveAction(ruleId: string, category: string): ActionTaken {
    return resolver.actionFor(ruleId, category);
  }

  // The policy's action for one finding, where a block on a fabricated provider
  // token (a hand-typed value such as a run of consecutive characters) is
  // lowered to a warn. The finding is still recorded; an issued token is never
  // lowered, and a rule in `blockRules` is not routed through here.
  function policyActionFor(finding: MatchResult): ActionTaken {
    const action = resolveAction(finding.ruleId, finding.category);
    return lowerFabricatedBlock(action, finding);
  }

  // The fixed policy's action for a finding, or what its enforcing script made of it. This is the
  // one place a script's answer enters a decision: what follows (a block rule, the redact
  // fallback, the ceiling, an exception) reads it as it reads the fixed policy.
  function appliedActionFor(finding: MatchResult): ActionTaken {
    return scriptOutcomes.get(finding) ?? policyActionFor(finding);
  }

  // The action that applies to ONE finding: an excepted finding's action is
  // 'allow' — its grant was already consumed — and every other finding resolves
  // through its own rule/category policy. This is per-finding, unlike `decide`'s
  // worst-first collapse across the whole capture: a capture that mixes a
  // blocked secret with a warned code-context match applies 'block' to the
  // former and 'warn' to the latter.
  //
  // The legacy global ceiling is applied THROUGH this function — inside the
  // `resolveEnforcedAction` it delegates to — so this stays the single
  // definition of the action that actually applied: when it is enabled, 'warn'
  // handling mode floors block/redact to warn. `decide`'s aggregate collapse and
  // the findings audit trail both resolve through this function, so neither can
  // record a stronger action than the capture actually took. The delegate is
  // pure and takes the flag as an argument, so the capped branch is reachable
  // from a test while the flag itself ships at false.
  function actionForFinding(
    finding: MatchResult,
    excepted?: ReadonlyMap<MatchResult, string>,
    rewritable = true,
  ): ActionTaken {
    if (excepted?.has(finding)) return 'allow';
    // A redact the CALLER cannot carry out degrades in the one place the action
    // is resolved, so the decision the hook emits, the findings row and the
    // blocked-detections ledger cannot disagree about what was enforced. Doing
    // it in the hook instead is what left an escalated deny recorded as
    // 'redact'; a downgrade recorded that way would be worse still, claiming a
    // masking that never happened while the raw value went through.
    return resolveEnforcedAction(
      blockRules?.has(finding.ruleId) ? 'block' : appliedActionFor(finding),
      {
        policyMode,
        redactFallback,
        rewritable,
        ceilingEnabled: ENFORCEMENT_CEILING_ENABLED,
      },
    );
  }

  function ruleNamesOf(findings: readonly MatchResult[]): Record<string, string> | undefined {
    const names: Record<string, string> = {};
    for (const { ruleId } of findings) {
      const name = nameOf.get(ruleId);
      if (name !== undefined && name !== '') names[ruleId] = name;
    }
    return Object.keys(names).length === 0 ? undefined : names;
  }

  function decide(
    findings: MatchResult[],
    text: string,
    excepted?: ReadonlyMap<MatchResult, string>,
    rewritable = true,
  ): CaptureResult {
    if (findings.length === 0) return { action: 'log', text, findings: [] };

    const actionFor = (finding: MatchResult): ActionTaken =>
      actionForFinding(finding, excepted, rewritable);

    // What did a redact this capture cannot carry out resolve to? Found by
    // asking what the SAME finding would have resolved to on a rewritable
    // field: where that is `redact` and this field is not rewritable, the
    // degrade fired, and `actionFor` gives what it became.
    //
    // The ACTION, not the fact. `worst` below is the strongest action across
    // every finding, so a capture mixing a degraded redact with a `block`
    // policy returns `block` for a reason that has nothing to do with the
    // fallback — and a consumer handed only "something degraded" cannot tell
    // those apart. It then explains a deny by naming a fallback the workspace
    // never set.
    //
    // Derived rather than tracked, so it cannot disagree with the action
    // returned beside it — and absent whenever the ceiling already ruled the
    // redact out, since then no masking was ever on offer to lose.
    const degradedActions = rewritable
      ? []
      : findings.filter((f) => actionForFinding(f, excepted, true) === 'redact').map(actionFor);
    const degraded =
      degradedActions.length === 0
        ? {}
        : { redactDegradedTo: degradedActions.reduce((a, b) => strongerAction(a, b)) };

    // `worst` already reflects the legacy global ceiling: actionForFinding caps
    // block/redact to warn when it is enabled, so the collapse inherits the cap
    // and never needs to re-apply it here.
    let worst: ActionTaken = 'log';
    for (const finding of findings) {
      worst = strongerAction(worst, actionFor(finding));
    }

    if (worst === 'block') return { action: 'block', text: null, findings, ...degraded };
    if (worst === 'redact') {
      const redactFindings = findings.filter((f) => actionFor(f) === 'redact');
      // The subset whose own detection chose Redact & Vault. A per-finding
      // split, not a per-capture one: a capture mixing a vaulted secret with a
      // one-way-redacted PII match must vault only the first, which is the whole
      // point of moving reversibility onto the per-detection axis.
      //
      // Filtered from redactFindings rather than from `findings`, so a rule
      // assigned Redact & Vault whose finding resolved to some OTHER action
      // (an exception downgraded it to 'allow', a category policy floored it)
      // cannot be vaulted — only a value actually being stripped is ever kept.
      const reversibleFindings = redactFindings.filter((f) => resolver.isReversible(f.ruleId));
      return {
        action: 'redact',
        text: redact(text, redactFindings),
        findings,
        enforcedFindings: redactFindings,
        reversibleFindings,
        // No `degraded` here, and it is not an omission: `rewritable` is per
        // CAPTURE, so on an unrewritable field every redact has already become
        // the fallback and this branch is unreachable. Spreading it would read
        // as a case that can happen.
      };
    }
    return { action: worst, text, findings, ...degraded };
  }

  // Compute (and memoize per call) the keyed identity fingerprint of a finding's
  // raw match (invisible padding characters removed; `rawMatch` itself stays
  // byte-exact) — at most once per finding.
  function fingerprintOf(
    key: FingerprintKey,
    finding: MatchResult,
    cache: Map<MatchResult, string>,
  ): string {
    let fp = cache.get(finding);
    if (fp === undefined) {
      fp = fingerprintValue(key, finding.rawMatch);
      cache.set(finding, fp);
    }
    return fp;
  }

  // The fingerprint grants and the blocked-detections ledger key a finding by:
  // its canonical value's, so every spelling of one email address or phone
  // number is one grant. Memoized per call like `fingerprintOf`.
  function grantFingerprintOf(
    key: FingerprintKey,
    finding: MatchResult,
    cache: Map<MatchResult, string>,
  ): string {
    let fp = cache.get(finding);
    if (fp === undefined) {
      fp = grantFingerprint(key, finding.ruleId, finding.rawMatch);
      cache.set(finding, fp);
    }
    return fp;
  }

  // The exception matching step (between scan and the action collapse). Fails
  // SECURE end to end: any error — inside or out — yields "no exceptions
  // applied" and enforcement proceeds as usual. Consumption happens ONCE per
  // unique (ruleId, fingerprint) pair per capture, even when the same value
  // appears in multiple spans; every span of a consumed pair is downgraded.
  async function applyExceptions(
    findings: MatchResult[],
    ctx: ExceptionEvalContext,
    fpCache: Map<MatchResult, string>,
    text: string,
  ): Promise<{ excepted: Map<MatchResult, string>; exceptionIds: string[] }> {
    const excepted = new Map<MatchResult, string>();
    const exceptionIds: string[] = [];
    try {
      // Legacy global ceiling (disabled by default). When enabled, 'warn'
      // handling mode blocks/redacts nothing, so there is no enforcement to
      // bypass — evaluating would only burn use budgets.
      if (ENFORCEMENT_CEILING_ENABLED && policyMode === 'warn') return { excepted, exceptionIds };
      const enforced = findings.filter((f) => {
        if (blockRules?.has(f.ruleId)) return true;
        const action = appliedActionFor(f);
        return action === 'block' || action === 'redact';
      });
      // A grant spends a use, so it applies only where something is enforced. An
      // allow rule spends nothing and also keeps a recorded-only detection out
      // of the findings.
      if (enforced.length > 0 && bundleExceptions.length > 0) {
        await applyGrants(enforced, ctx, fpCache, excepted, exceptionIds);
      }
      if (findings.length > 0 && bundleAllowRules.length > 0) {
        applyAllowRules(findings, ctx, text, excepted);
      }
      return { excepted, exceptionIds };
    } catch {
      // Any evaluation error → no exceptions applied; enforcement proceeds.
      return { excepted: new Map<MatchResult, string>(), exceptionIds: [] };
    }
  }

  // The allow rules step: each finding no grant covered is let
  // through by the first allow rule that matches it. Uses are counted best
  // effort and never change the decision.
  function applyAllowRules(
    findings: readonly MatchResult[],
    ctx: ExceptionEvalContext,
    text: string,
    excepted: Map<MatchResult, string>,
  ): void {
    const remaining = findings.filter((finding) => !excepted.has(finding));
    if (remaining.length === 0) return;
    const matched = matchAllowRules(remaining, bundleAllowRules, ctx, text, keyForEvaluation());
    if (matched.size === 0) return;
    for (const [finding, id] of matched) excepted.set(finding, id);
    // Inside an async function, so a store that throws synchronously is caught too.
    const count = async (): Promise<void> => {
      await gateway.recordAllowRuleUse?.([...new Set(matched.values())]);
    };
    count().catch(() => undefined);
  }

  // The per-value grants step: matches by (rule, fingerprint) and consumes one
  // use of each grant it applies.
  async function applyGrants(
    enforced: readonly MatchResult[],
    ctx: ExceptionEvalContext,
    fpCache: Map<MatchResult, string>,
    excepted: Map<MatchResult, string>,
    exceptionIds: string[],
  ): Promise<void> {
    const key = keyForEvaluation();
    if (!key) return;

    // Grants written under a rotated-away key version never match. Key
    // collisions cannot shadow one another here: uq_exceptions_active
    // guarantees at most ONE active grant per (rule, fingerprint,
    // keyVersion), and the bundle carries active grants only.
    const entries = new Map<string, ExceptionBundleEntry>();
    for (const entry of bundleExceptions) {
      if (entry.keyVersion === key.version) {
        entries.set(`${entry.ruleId}:${entry.valueFingerprint}`, entry);
      }
    }
    if (entries.size === 0) return;

    // Group enforced findings by (ruleId, grant fingerprint) so one consume
    // covers every span of the same value in this capture.
    const groups = new Map<string, MatchResult[]>();
    for (const finding of enforced) {
      const pair = `${finding.ruleId}:${grantFingerprintOf(key, finding, fpCache)}`;
      const group = groups.get(pair);
      if (group) group.push(finding);
      else groups.set(pair, [finding]);
    }

    // A grant written before its rule had a canonical form carries the exact
    // fingerprint. Over a spelling that is already canonical the two are equal,
    // so it covers every spelling; over any other it covers that one only.
    const candidates: [ExceptionBundleEntry, MatchResult[]][] = [];
    for (const [pair, group] of groups) {
      const canonical = entries.get(pair);
      if (canonical) {
        candidates.push([canonical, group]);
        continue;
      }
      if (!CANONICAL_GRANT_RULES.includes(group[0]?.ruleId ?? '')) continue;
      const exact = new Map<string, MatchResult[]>();
      for (const finding of group) {
        const exactPair = `${finding.ruleId}:${fingerprintValue(key, finding.rawMatch)}`;
        if (exactPair === pair || !entries.has(exactPair)) continue;
        const spelled = exact.get(exactPair);
        if (spelled) spelled.push(finding);
        else exact.set(exactPair, [finding]);
      }
      for (const [exactPair, spelled] of exact) {
        const entry = entries.get(exactPair);
        if (entry) candidates.push([entry, spelled]);
      }
    }

    const now = Date.now();
    const preAuthorized = new Set(ctx.preAuthorizedGrantIds ?? []);
    for (const [entry, group] of candidates) {
      // A crossing this capture already spent: apply without consuming and
      // without re-checking the budget the crossing just used up.
      if (preAuthorized.has(entry.id)) {
        if (!conditionsMatch(entry.conditions, ctx)) continue;
        for (const finding of group) excepted.set(finding, entry.id);
        exceptionIds.push(entry.id);
        continue;
      }
      if (!entryIsActive(entry, now) || !conditionsMatch(entry.conditions, ctx)) {
        continue;
      }
      // Fail-secure consume: a throw counts as "does not apply".
      let consumed: boolean;
      try {
        consumed = await gateway.consumeException(entry.id);
      } catch {
        consumed = false;
      }
      if (!consumed) continue;
      for (const finding of group) excepted.set(finding, entry.id);
      exceptionIds.push(entry.id);
    }
  }

  // When the FINAL decision (post-exception) is block/redact, record one
  // blocked-detections ledger row per unique still-enforced (ruleId,
  // fingerprint) pair — the CLI approve flow turns these into grants. Purely
  // best-effort bookkeeping: requires an ALREADY-available fingerprint key and
  // never affects the decision. Returns the recorded references.
  async function recordBlockedDetections(
    decision: CaptureResult,
    excepted: ReadonlyMap<MatchResult, string>,
    ctx: ExceptionEvalContext,
    fpCache: Map<MatchResult, string>,
    rewritable = true,
  ): Promise<BlockedDetectionRef[]> {
    const references: BlockedDetectionRef[] = [];
    try {
      if (decision.action !== 'block' && decision.action !== 'redact') return references;
      const key = keyForLedger();
      if (!key) return references;
      const seen = new Set<string>();
      for (const finding of decision.findings) {
        // The same per-finding resolution the findings write uses, so the ledger
        // and the findings table agree by construction on what was enforced
        // (excepted findings resolve to 'allow' and are skipped here).
        const action = actionForFinding(finding, excepted, rewritable);
        if (action !== 'block' && action !== 'redact') continue;
        const fp = grantFingerprintOf(key, finding, fpCache);
        const pair = `${finding.ruleId}:${fp}`;
        if (seen.has(pair)) continue;
        seen.add(pair);
        const reference = randomUUID().replaceAll('-', '').slice(0, 6);
        const maskedValue = maskMatch(finding.rawMatch);
        try {
          await gateway.recordBlockedDetection({
            reference,
            ruleId: finding.ruleId,
            category: finding.category,
            valueFingerprint: fp,
            keyVersion: key.version,
            maskedValue,
            sessionId: ctx.metadata?.sessionId ?? null,
            repo: isRepoShapedScopeKey(ctx.repoKey) ? (ctx.repoKey ?? null) : null,
          });
          // The rich ref keeps the adapter's masked preview aligned BY
          // CONSTRUCTION with the ledger row the reference points at — the
          // message can never describe a different value than approve resolves.
          references.push({ reference, ruleId: finding.ruleId, maskedValue });
        } catch {
          // best-effort: a failed ledger write never affects the decision
        }
      }
    } catch {
      // best-effort bookkeeping only
    }
    return references;
  }

  // What each script attached to a finding answers for it, with the fixed policy's action it was
  // told. Scripts only observe here: the answer never reaches the action. A failure anywhere in
  // this step leaves the capture as the fixed policy decides it.
  async function answerPolicyScripts(
    findings: readonly MatchResult[],
    call: ScriptCall | undefined,
    rewritable: boolean,
  ): Promise<{ finding: MatchResult; answer: ScriptAnswer; fixed: ActionTaken }[]> {
    if (policyScripts === undefined || call === undefined) return [];
    try {
      const harness = Harness.safeParse(harnessFromTool(call.sourceTool));
      if (!harness.success) return [];
      const budget = policyScripts.budget();
      const answered: { finding: MatchResult; answer: ScriptAnswer; fixed: ActionTaken }[] = [];
      for (const finding of findings) {
        if (!policyScripts.appliesTo(finding)) continue;
        const fixed = policyActionFor(finding);
        const others = findings.filter((other) => other !== finding);
        const context: PolicyScriptContext = {
          finding: {
            ruleId: finding.ruleId,
            category: finding.category,
            severity: finding.severity,
            confidence: finding.confidence,
            maskedValue: safeMaskedMatch(finding.rawMatch),
            spanLength: finding.span.end - finding.span.start,
            detectionName: nameOf.get(finding.ruleId) ?? finding.ruleId,
          },
          call: {
            captureKind: call.kind,
            toolName: call.toolName ?? null,
            model: call.model ?? null,
            harness: harness.data,
            rewritable,
          },
          findings: others.map(({ ruleId, category, severity }) => ({
            ruleId,
            category,
            severity,
          })),
          fixed,
        };
        for (const answer of await policyScripts.answer(finding, context, budget)) {
          answered.push({ finding, answer, fixed });
        }
      }
      policyScripts.finish();
      return answered;
    } catch {
      return [];
    }
  }

  // A script's message as the developer reads it: plain text on one line, within its limit, and only
  // where the script warned, redacted or blocked and the finding is warned, redacted or blocked.
  function shownMessage(message: string, said: ActionTaken, applied: ActionTaken): string[] {
    const shown = (action: ActionTaken): boolean =>
      action === 'warn' || action === 'redact' || action === 'block';
    if (!shown(said) || !shown(applied)) return [];
    const plain = message
      .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, POLICY_SCRIPT_LIMITS.messageChars);
    return plain === '' ? [] : [plain];
  }

  // Which script decides each finding, and what its answer, or its attachment's fallback, comes to
  // once the host has held it to the least it allows. Of the enforcing scripts attached to a
  // finding the one attached to its rule decides, else the first in the bundle; the others, and
  // every shadow script, are only recorded.
  function settlePolicyScripts(
    answered: { finding: MatchResult; answer: ScriptAnswer; fixed: ActionTaken }[],
  ): SettledScript[] {
    const settled: SettledScript[] = answered.map((item) => ({
      ...item,
      decides: false,
      clamped: false,
    }));
    const byFinding = new Map<MatchResult, SettledScript[]>();
    for (const item of settled) {
      byFinding.set(item.finding, [...(byFinding.get(item.finding) ?? []), item]);
    }
    for (const [finding, items] of byFinding) {
      const enforcing = items.filter((item) => item.answer.enforcing);
      const chosen = enforcing.find((item) => item.answer.byRule) ?? enforcing[0];
      if (chosen === undefined) continue;
      const { answer, fixed } = chosen;
      const outcome = clampAction({
        asked:
          answer.result === 'decided' && answer.scriptAction
            ? answer.scriptAction
            : answer.fallback,
        fixed,
        category: finding.category,
        mayLower: answer.mayLower && localFloor !== undefined,
        locked: lockedCategories,
        floor: strongestOf(
          opts?.policyScripts?.floor?.(finding),
          localFloor?.actionFor(finding.ruleId, finding.category),
        ),
      });
      chosen.decides = true;
      chosen.clamped = outcome.clamped;
      scriptOutcomes.set(finding, outcome.action);
    }
    return settled;
  }

  // The shared scan → exception match → decide → ledger pipeline behind both
  // processText and capture. `variableNames` is set only where the findings
  // are recorded, so a decision-only caller never pays for name extraction.
  async function evaluate(
    text: string,
    context: ScanContext | undefined,
    ctx: ExceptionEvalContext,
    rewritable = true,
    variableNames = false,
    scriptCall?: ScriptCall,
  ): Promise<{
    decision: CaptureResult;
    excepted: Map<MatchResult, string>;
    exceptionIds: string[];
  }> {
    try {
      await ensureInitialized();
      // Vault pointers are blanked out of the scanned text first, so no
      // installed rule can ever match inside one (same-length filler keeps
      // every other offset valid against the original text). The shielded text
      // is what crosses into the worker too: "no rule ever sees a pointer" has
      // to hold wherever the engine runs, and the spans stay comparable because
      // the filler preserves every offset.
      // ensureInitialized either assigns `scanner` or throws, so this cannot
      // fire — and it is a guard rather than a second `scan()` call precisely
      // because of that. A fallback arm here would be unreachable code on the
      // one line where the pointer shield has to be applied, i.e. a place for
      // the two paths to drift apart unnoticed. The outer catch owns the
      // impossible case; it must never be an unshielded scan.
      if (!scanner) throw new Error('the runtime initialized without a scanner');
      const shielded = shieldPointers(text);
      let matched: MatchResult[];
      if (largeInput !== undefined && shielded.text.length >= largeInput.thresholdChars) {
        const outcome = await scanner.scanBounded(shielded.text, context, {
          budgetMs: largeInput.budgetMs,
          startBudgetMs: largeInput.startBudgetMs,
          remainingMs: readRemainingMs(largeInput),
          refuses: largeInput.refuses,
        });
        // RETURNED, never thrown: the catch below fails open, and a field that
        // could not be scanned is exactly the one the caller asked to refuse.
        // Nothing was found because nothing finished, so there is nothing for
        // the exception or ledger steps to act on either.
        if (outcome.status !== 'ok') {
          return {
            decision: { action: 'block', text: null, findings: [], scanIncomplete: outcome.status },
            excepted: new Map<MatchResult, string>(),
            exceptionIds: [],
          };
        }
        matched = outcome.findings;
      } else {
        matched = await scanner.scan(shielded.text, context);
      }
      const unshielded = dropShieldedFindings(matched, shielded.spans);
      const findings = variableNames ? withVariableNames(unshielded, shielded.text) : unshielded;
      const scriptAnswers = settlePolicyScripts(
        await answerPolicyScripts(findings, scriptCall, rewritable),
      );
      const fpCache = new Map<MatchResult, string>();
      const { excepted, exceptionIds } = await applyExceptions(
        findings,
        ctx,
        fpCache,
        shielded.text,
      );
      const decision = decide(findings, text, excepted, rewritable);
      const scriptDecisions: PolicyScriptDecision[] = scriptAnswers.map(
        ({ finding, answer, fixed, decides, clamped }) => ({
          scriptId: answer.scriptId,
          version: answer.version,
          ruleId: answer.ruleId,
          mode: decides ? 'enforcing' : 'shadow',
          result: answer.result,
          ...(answer.scriptAction === undefined ? {} : { scriptAction: answer.scriptAction }),
          fixedAction: fixed,
          finalAction: actionForFinding(finding, excepted, rewritable),
          clamped,
        }),
      );
      if (scriptDecisions.length > 0) {
        const kept = scriptDecisions.slice(0, POLICY_SCRIPT_LIMITS.decisionsPerCapture);
        decision.policyScripts = kept;
        if (kept.length < scriptDecisions.length) {
          decision.policyScriptsDropped = scriptDecisions.length - kept.length;
        }
        const messages = scriptAnswers.flatMap(({ finding, answer, decides }) =>
          decides && answer.result === 'decided' && answer.message !== undefined
            ? shownMessage(
                answer.message,
                answer.scriptAction ?? 'allow',
                actionForFinding(finding, excepted, rewritable),
              )
            : [],
        );
        if (messages.length > 0) decision.policyScriptMessages = [...new Set(messages)];
      }
      const ruleNames = ruleNamesOf(findings);
      if (ruleNames !== undefined) decision.ruleNames = ruleNames;
      const blockedReferences = await recordBlockedDetections(
        decision,
        excepted,
        ctx,
        fpCache,
        rewritable,
      );
      if (blockedReferences.length > 0) decision.blockedReferences = blockedReferences;
      if (excepted.size > 0) decision.exceptedFindings = [...excepted.keys()];
      return { decision, excepted, exceptionIds };
    } catch {
      // Fail-open: a scan/policy error must never break the host session.
      return {
        decision: { action: 'log', text, findings: [] },
        excepted: new Map<MatchResult, string>(),
        exceptionIds: [],
      };
    }
  }

  // `context` scopes appliesTo-tagged rules to the text's language when a file
  // path is known (the worktree scan); hook-path prompts pass none and run the
  // full ruleset.
  //
  // `opts.rewritable` is the same per-field flag `capture` takes, forwarded to
  // the same resolution — a caller that inspects a field it cannot rewrite gets
  // the degraded action whether or not it goes on to persist an event. Omitted,
  // it is `true`, so every existing caller is unchanged.
  async function processText(
    text: string,
    context?: ScanContext,
    opts: DecisionOptions = {},
  ): Promise<CaptureResult> {
    return (await evaluate(text, context, {}, opts.rewritable, false, opts.scriptCall)).decision;
  }

  // The first half of a capture: scan, exceptions, the decision and the ledger.
  // Nothing is written to the event store here. Split from the write so a caller
  // can decide first and record only if the outcome is one it acts on
  // (captureDeferred); `capture` is the two back to back.
  async function evaluateCapture(
    input: CaptureInput,
    opts: CaptureOptions,
  ): Promise<EvaluatedCapture> {
    // Added latency is measured from here — the caller is blocked from this
    // line until `capture` returns, and everything between here and the event
    // build below is inspection work the host session waits on. A capture that
    // brought its own `occurredAt` is replaying past work (the transcript
    // backfill, the worktree scan), so it is never timed: its scan duration is
    // latency nobody experienced, and mixing background work into the sample
    // would misdescribe what inspection costs a live session.
    //
    // What the sample can NOT correct for is the persistence policy above it: a
    // capture that is measured but never recorded (`persist: 'with-findings'`
    // with nothing found and nothing refused — see the early return below)
    // carries its measurement nowhere. The skew therefore follows that
    // CONDITION — a live capture the caller passed 'with-findings' — and not any
    // particular kind; enumerating kinds here is what went stale last time. Both
    // 'tool_use' (the pre-tool-use hooks) and 'response' (the post-tool-use
    // hooks, which see every Read file and Bash stream) are live and
    // 'with-findings' today, so for each the recorded set is the findings-bearing
    // subset plus any refused field, whose reading includes the bounded scan's
    // wait; both do more work than the clean captures they stand in for. Any
    // reader aggregating this field inherits that skew.
    //
    // `persist: 'never'` is the other condition, and the stronger one: nothing
    // it measures is ever recorded, so it is not timed at all. Its captures (a
    // web chat on a machine that withholds them) are absent from the sample
    // rather than skewing it.
    const timingStartedAt =
      input.occurredAt === undefined && opts.persist !== 'never' ? startTiming() : undefined;
    const { decision, excepted, exceptionIds } = await evaluate(
      input.text,
      {
        filePath: input.metadata?.filePath,
        eventKind: opts.kindScopedRules === false ? undefined : input.kind,
        writtenRegions: opts.writtenRegions,
      },
      {
        sourceTool: input.sourceTool,
        metadata: input.metadata,
        repoKey: input.repoKey ?? input.scopeKey,
        preAuthorizedGrantIds: opts.preAuthorizedGrantIds,
      },
      opts.rewritable,
      true,
      {
        kind: input.kind,
        sourceTool: input.sourceTool,
        toolName: input.metadata?.toolName,
        model: input.metadata?.model,
      },
    );
    return { decision, excepted, exceptionIds, timingStartedAt };
  }

  // The second half: the event with masked content and its masked findings.
  async function persistCapture(
    input: CaptureInput,
    opts: CaptureOptions,
    { decision, excepted, exceptionIds, timingStartedAt }: EvaluatedCapture,
    alsoMasked: ReadonlySet<string> = new Set(),
  ): Promise<void> {
    const filePath = input.metadata?.filePath;
    // 'with-findings' (the historical backfill) only persists messages that
    // actually leaked something, so a 30-day transcript sweep doesn't flood the
    // store with benign events. The live hook path keeps the default 'always'.
    // 'never' records no event at all, found, clean or refused: the decision
    // the caller holds is still returned and enforced.
    if (opts.persist === 'never') return;
    // A refused field has no findings either, and is not clean: 'with-findings'
    // records it anyway, so a refusal leaves the same trace a block does.
    // A capture marked for forwarding is recorded clean too, its text cut to
    // the mark's cap.
    const clean = decision.findings.length === 0 && decision.scanIncomplete === undefined;
    if (opts.persist === 'with-findings' && clean && opts.forward === undefined) {
      return;
    }
    try {
      // Secrets-at-rest: persist the text with the span of every finding whose
      // OWN action is redact or stronger masked, and keep content_hash of the
      // ORIGINAL so dedup has a stable fingerprint. The filter resolves each
      // finding exactly as the audit trail below does (actionForFinding), so
      // the stored record mirrors what actually crossed rather than describing
      // a stricter capture than the one that happened: a detection assigned
      // Monitor or Warn was asked to log the value, not to strip it, and a
      // finding an EXCEPTION downgraded to 'allow' is the user's own decision
      // about that specific value — masking it here would hide from them the
      // thing they approved. A block-action finding is masked, since block
      // outranks redact and nothing was allowed to cross at all.
      //
      // Only detected spans are masked either way: content outside them is
      // stored as-is in the local store, protected by file permissions, not
      // encryption (e.g. a keyword rule whose span covers only the key label
      // leaves the value after it in the stored content).
      //
      // `redact` folds OVERLAPPING findings into one region spanning their
      // union, so a masked span that overlaps an unmasked one is still covered
      // end to end — every finding handed to it lies wholly inside a region.
      // Filtering can only SHRINK a region, never leave part of a masked
      // finding standing.
      const contentHash = contentHashOf(input.text);
      // Total over ActionTaken and free of anything that can throw — it runs
      // inside the catch-all below, where a fault would cost the row entirely.
      const maskedFindings = decision.findings.filter(
        (match) =>
          alsoMasked.has(match.rawMatch) ||
          isActionAtLeast(actionForFinding(match, excepted, opts.rewritable), 'redact'),
      );
      // A REFUSED field (`scanIncomplete`) stores no content at all. It was
      // never scanned, so it has no findings to mask — and that is not the same
      // as having nothing to mask: anything in it, a secret included, would
      // land in the store verbatim, and an attached machine would forward it.
      // `Event.content` is a required string, so the row carries '' and keeps
      // `contentHash` of the original, which is what correlates it.
      //
      // A whole-file capture handed a vault holds each detected secret there and
      // stores its pointer in place of the value, whatever the action, an
      // exception's allow included; without vault consent the vault holds
      // nothing and the content is as above.
      const vaulted =
        opts.vault !== undefined &&
        decision.scanIncomplete === undefined &&
        input.kind === 'code_change' &&
        filePath !== undefined &&
        input.metadata?.wholeFile === true
          ? await opts.vault.vaultSpans(input.text, decision.findings, {
              selected: new Set(decision.findings.filter((match) => isScanVaultable(match))),
              sighting: { location: filePath, kind: 'file' },
            })
          : new Map<MatchResult, string>();
      const cut =
        clean && opts.forward !== undefined
          ? cutForForward(input.text, opts.forward.maxChars)
          : undefined;
      const storedContent =
        decision.scanIncomplete !== undefined
          ? ''
          : cut !== undefined
            ? cut.content
            : composeAtRestContent(input.text, maskedFindings, vaulted);
      const contentTruncatedFrom =
        cut === undefined ? undefined : (cut.truncatedFrom ?? opts.forward?.truncatedFrom);
      // Stamp the applied exception ids onto the persisted event so the trail
      // shows WHY an enforced category passed (a declared EventMetadata field).
      // The measurement is read HERE, immediately before the event is built,
      // because the value has to be inside the row being written — so it spans
      // detection, exception resolution and redaction, and stops short of the
      // store write itself. It is therefore a lower bound on what the hook
      // costs end to end, and `EventMetadata.inspectionMs` says so; an absent
      // reading is left absent rather than defaulted.
      const inspectionMs = elapsedMs(timingStartedAt);
      // The degrade, recorded on the row it happened to. Without it the stored
      // finding says `warn` and nothing distinguishes a detection the user
      // ASSIGNED Warn from one assigned Redact on a field that could not take
      // one — the second is a masking the host could not perform, which is what
      // a reader asking "why did this go through" needs to see.
      const redactDegradedTo = decision.redactDegradedTo;
      // The refusal, recorded on its row: the content stored above is '' and
      // there are no findings, which is what a clean empty capture looks like.
      const scanIncomplete = decision.scanIncomplete;
      const metadata =
        exceptionIds.length > 0 ||
        inspectionMs !== undefined ||
        redactDegradedTo !== undefined ||
        scanIncomplete !== undefined ||
        contentTruncatedFrom !== undefined ||
        decision.policyScripts !== undefined
          ? {
              ...input.metadata,
              ...(exceptionIds.length > 0 ? { exceptionIds } : {}),
              ...(inspectionMs !== undefined ? { inspectionMs } : {}),
              ...(redactDegradedTo !== undefined ? { redactDegradedTo } : {}),
              ...(scanIncomplete !== undefined ? { scanIncomplete } : {}),
              ...(contentTruncatedFrom !== undefined ? { contentTruncatedFrom } : {}),
              ...(decision.policyScripts !== undefined
                ? { policyScripts: decision.policyScripts }
                : {}),
              ...(decision.policyScriptsDropped !== undefined
                ? { policyScriptsDropped: decision.policyScriptsDropped }
                : {}),
            }
          : input.metadata;
      const event = buildIngestEvent({
        kind: input.kind,
        sourceTool: input.sourceTool,
        content: storedContent,
        contentHash,
        occurredAt: input.occurredAt,
        metadata,
      });
      // At-rest finding identity: only worktree-scan captures (kind ===
      // 'code_change', always carrying a filePath) get a stable finding_key
      // (see finding-key.ts) — a re-scan of the same file reconciles onto the
      // same findings row instead of duplicating it (SqliteFindingsRepository's
      // ON CONFLICT (finding_key) upsert). In-flight captures (prompt/response)
      // are streamed once and never re-scanned, so there is nothing to
      // correlate against and they carry no key. keyForLedger() MAY mint the
      // fingerprint key here on first use — same rationale as
      // recordBlockedDetections below: the first at-rest finding is the moment
      // a stable value fingerprint becomes relevant.
      const isAtRest = input.kind === 'code_change' && filePath !== undefined;
      const findingKeyFingerprintKey = isAtRest ? keyForLedger() : null;
      const findingKeyFpCache = new Map<MatchResult, string>();
      // Line, column and the masked excerpt of each finding, built here while
      // the raw text is in memory: the stored content is redacted, so its
      // offsets no longer line up with the spans once anything was masked.
      const locate = createFindingLocator({
        text: input.text,
        basis: input.metadata?.wholeFile === true ? 'file' : (input.lineBasis ?? 'excerpt'),
        hits: decision.findings,
        evidenceOf,
        backstopRules: bundledMaskingRules(),
        enforcedHits: new Set([...maskedFindings, ...vaulted.keys()]),
      });
      // Mask the real secret here — no finding row ever carries the raw value,
      // whatever the action resolved to and whatever the stored content shows.
      // Every finding is recorded with the action that actually applied to IT —
      // its own policy resolution, or 'allow' when a grant excepted it — not the
      // capture's collapsed decision, so the findings table stays the one
      // enforcement audit trail.
      // An excepted detection is kept apart from the findings, under the grant
      // that let it through, so it is never counted as one.
      const findings: DetectedFindingWithKey[] = [];
      const exceptedHits: ExceptedHit[] = [];
      for (const match of decision.findings) {
        const maskedMatch = maskMatch(match.rawMatch);
        const findingKey =
          isAtRest && filePath
            ? computeFindingKey({
                ruleId: match.ruleId,
                filePath,
                // The keyed HMAC of the value as detected when a key is
                // available. A grant and the blocked ledger use
                // grantFingerprint, which differs for the email and phone
                // rules. Falls back to the masked match so at-rest findings still get
                // a stable (if weaker) identity on a workspace with no dataDir.
                // Both ignore the same invisible padding, so a clean and a
                // padded occurrence of one secret key alike on either path.
                valueFingerprint: findingKeyFingerprintKey
                  ? fingerprintOf(findingKeyFingerprintKey, match, findingKeyFpCache)
                  : maskedMatch,
              })
            : undefined;
        const exceptionId = excepted.get(match);
        if (exceptionId !== undefined) {
          const { line, col } = locate(match);
          exceptedHits.push({
            id: randomUUID(),
            exceptionId,
            eventId: event.id,
            ruleId: match.ruleId,
            category: match.category,
            severity: match.severity,
            span: match.span,
            maskedMatch,
            line,
            col,
            ...(findingKey ? { findingKey } : {}),
            detectedAt: event.occurredAt,
          });
          continue;
        }
        findings.push({
          id: randomUUID(),
          eventId: event.id,
          ruleId: match.ruleId,
          category: match.category,
          severity: match.severity,
          span: match.span,
          maskedMatch,
          actionTaken: actionForFinding(match, excepted, opts.rewritable),
          confidence: match.confidence,
          ...(findingKey ? { findingKey } : {}),
          ...(match.variableName === undefined ? {} : { variableName: match.variableName }),
          location: locate(match),
        });
      }
      // The scope key rides BESIDE the event, never inside it. `event` is the
      // wire shape (`IngestEvent` is what POST /v1/events carries, and a
      // forwarding gateway sends it as built), so a key on its metadata would
      // leave the machine with every capture. On the record, only a gateway
      // that reads it sees it. Spread only when present, so a keyless record
      // is the record every caller built before the key existed. The review
      // candidates ride the same way.
      const reviewCandidates = reviewCandidatesOf(decision.findings);
      await gateway.recordCapture({
        event,
        findings,
        dedupe: opts.dedupe,
        ...(input.scopeKey !== undefined ? { scopeKey: input.scopeKey } : {}),
        ...(vaulted.size > 0
          ? {
              vaulted: [...vaulted].map(([match, pointer]) => ({ raw: match.rawMatch, pointer })),
            }
          : {}),
        ...(reviewCandidates.length > 0 ? { reviewCandidates } : {}),
        ...(exceptedHits.length > 0 ? { excepted: exceptedHits } : {}),
      });
      // Thread the produced at-rest finding_keys back onto the decision (the
      // scanner's re-scan resolver diffs these against a path's previously-open
      // keys). Only meaningful for at-rest captures — an in-flight capture's
      // findings never carry a findingKey, so mapping would yield [].
      if (isAtRest) {
        decision.findingKeys = findings
          .map((f) => f.findingKey)
          .filter((k): k is string => k !== undefined && k !== null);
        const exceptedKeys = exceptedHits
          .map((hit) => hit.findingKey)
          .filter((k): k is string => k !== undefined);
        if (exceptedKeys.length > 0) decision.exceptedFindingKeys = exceptedKeys;
      }
    } catch {
      // Fail-open: a persistence failure never changes the enforcement decision.
    }
  }

  // The detections in `text` whose policy resolves to block or redact, with
  // nothing spent or written: no exception is consumed, no ledger row or event
  // recorded. For a caller re-checking text that something else has already
  // decided and recorded. An error yields none (the same fail-open the decision
  // paths have): this answers "is anything enforced here", never a verdict.
  async function enforcedIn(text: string, context?: ScanContext): Promise<MatchResult[]> {
    try {
      await ensureInitialized();
      if (!scanner) return [];
      const shielded = shieldPointers(text);
      const matched = await scanner.scan(shielded.text, context);
      return dropShieldedFindings(matched, shielded.spans).filter((finding) => {
        const action = policyActionFor(finding);
        return action === 'block' || action === 'redact';
      });
    } catch {
      return [];
    }
  }

  async function secretsIn(text: string, context?: ScanContext): Promise<MatchResult[]> {
    try {
      await ensureInitialized();
      if (!scanner) return [];
      const shielded = shieldPointers(text);
      const matched = await scanner.scan(shielded.text, context);
      return withVariableNames(dropShieldedFindings(matched, shielded.spans), shielded.text).filter(
        (finding) => finding.category === 'secret',
      );
    } catch {
      return [];
    }
  }

  async function capture(input: CaptureInput, opts: CaptureOptions = {}): Promise<CaptureResult> {
    const evaluated = await evaluateCapture(input, opts);
    await persistCapture(input, opts, evaluated);
    return evaluated.decision;
  }

  async function captureDeferred(
    input: CaptureInput,
    opts: CaptureOptions = {},
  ): Promise<DeferredCapture> {
    const evaluated = await evaluateCapture(input, opts);
    let recorded = false;
    return {
      result: evaluated.decision,
      record: async (record = {}) => {
        if (recorded) return;
        recorded = true;
        await persistCapture(input, opts, evaluated, new Set(record.maskValues ?? []));
      },
    };
  }

  // A stable fingerprint of the EFFECTIVE ruleset (bundled packs + pulled bundle
  // rules) — the worktree scanner keys its skip ledger on it, so any rule
  // addition/change/removal invalidates every "already scanned, clean" entry.
  // Hashed over id-sorted full rule content: a rule edit without a version bump
  // still changes the fingerprint. Fail-open toward rescanning: if the bundle
  // pull fails, return a nonce so no stale ledger entry is trusted.
  async function rulesetFingerprint(): Promise<string> {
    try {
      await ensureInitialized();
      const sorted = [...rules].sort((a, b) => a.id.localeCompare(b.id));
      return contentHashOf(JSON.stringify(sorted));
    } catch {
      return `unresolved-${randomUUID()}`;
    }
  }

  // True once a scan lost its worker and every pulled/custom-pack regex rule was
  // dropped for the rest of this process. A caller that records "this input was
  // scanned" against `rulesetFingerprint()` must not do so afterwards: the
  // fingerprint still names the full ruleset, so a clean row written now would
  // suppress a re-read that the dropped rules never got to make.
  function scanIsolationDegraded(): boolean {
    return scanner?.degraded() ?? false;
  }

  async function close(): Promise<void> {
    try {
      // The worker thread must not outlive the runtime that started it — a
      // stray thread would hold the process open past the hook's own exit. A
      // scanner kept for reuse is the exception: it outlives this runtime on
      // purpose, and `reuseScanners(false)` is what closes it.
      if (scanner !== undefined && keptScanner?.scanner !== scanner) await scanner.close();
    } catch {
      // A thread that will not shut down cleanly must not cost the caller its
      // store handle, which is the close that actually matters.
    }
    await gateway.close();
  }

  return {
    processText,
    capture,
    captureDeferred,
    enforcedIn,
    secretsIn,
    rulesetFingerprint,
    scanIsolationDegraded,
    close,
  };
}

// What the CALLER can do about the decision, as opposed to what the runtime
// does with it. Held apart from `CaptureOptions` because it shapes the ACTION
// rather than the write, so both decision paths take it: `capture` takes these
// plus its persistence options, and `processText` — which writes no event —
// takes only these.
export interface DecisionOptions {
  // Whether the CALLER can carry out a redaction on this text. Default true.
  //
  // Set false for a field the host offers no way to rewrite — Antigravity's
  // PreToolUse has no `updatedInput` at all, and Codex and Claude Code decline
  // to mask a field that EXECUTES, since masking would change what runs. A
  // resolved `redact` then degrades to `settings.redactFallback` HERE, inside
  // the one action resolution, rather than in the hook after the fact: the
  // enforcement decision, `findings.actionTaken` and the blocked-detections
  // ledger all read that resolution, so recording it anywhere else lets the
  // audit trail claim a redaction that never happened.
  //
  // Per FIELD, not per host: a host that can rewrite some inputs keeps true
  // redaction on those, and the same capture path serves both.
  rewritable?: boolean;
  // The call the text belongs to, told to the policy scripts attached to its findings. Without it
  // `processText` reads the fixed policy alone; `capture` takes its call from the input and
  // ignores this. The call is the caller's to state truthfully: a recorded decision does not carry
  // it, and a text decided without one is not marked as skipped.
  scriptCall?: ScriptCall;
}

// Persistence policy for capture(): 'always' records an event for every call
// (the live hook path, so the activity timeline is complete); 'with-findings'
// records when something was detected or the field was refused (a bounded scan
// that did not finish, `scanIncomplete`) and skips only a clean capture (the
// historical backfill and the live tool hooks); 'never' records no event and
// no finding, for text the caller may enforce on but must not keep (a web chat
// on a machine that withholds them). The evaluation is the same under every
// value, with the capture's own source tool and metadata: exceptions are
// matched against them, a single-use grant is spent (under 'never', with no
// event to name it), and a block or redact backed by findings writes the
// short-lived, masked blocked-detection ledger row the approve flow reads,
// carrying the capture's session id. A refused field is a block with no
// findings: it matches no exception, spends no grant and writes no ledger row,
// so under 'never' it leaves nothing at all. `processText` differs on exactly
// that context: it evaluates with none, so its ledger rows carry no session id
// and a grant conditioned on a source tool does not match there.
// `dedupe: 'content-hash'` marks the capture as re-runnable bulk ingest so the
// gateway drops content it has already recorded (fresh event ids on a re-run
// would otherwise duplicate rows). Never set it on the live hook path.
export interface CaptureOptions extends DecisionOptions {
  persist?: 'always' | 'with-findings' | 'never';
  dedupe?: 'content-hash';
  // Grant ids already spent by this capture's own pointer crossing (see
  // ExceptionEvalContext.preAuthorizedGrantIds).
  preAuthorizedGrantIds?: readonly string[];
  // For a whole-file `code_change` capture: holds each detected secret in the
  // vault, with a `file` sighting, and stores its pointer in the event content.
  vault?: AtRestVault | undefined;
  // Whether rules scoped by `appliesTo.eventKinds` run on this text. Default
  // true. Such a rule judges the capture itself (a command about to execute),
  // so a field that rides along with the call without executing — a tool
  // call's model-written description — passes false: the scan then carries no
  // event kind, every kind-scoped rule drops out for this text, and every rule
  // with no `eventKinds` (secrets, PII) runs exactly as it would otherwise.
  // Only rule selection changes: the event is still recorded under
  // `input.kind`, and the text is still scanned once, in the same scan call
  // (in process or in the worker) as any other capture.
  kindScopedRules?: boolean;
  // A command capture whose written files the caller extracted and scans as
  // their own captures: code_flaw findings inside these regions are dropped (see ScanContext).
  writtenRegions?: readonly (Span & { filePath?: string | undefined })[];
  // Records a clean capture that 'with-findings' would skip, so an attached
  // machine forwards it, with its content cut to `maxChars` (`cutForForward`).
  // A capture with findings, or a refused one, is recorded as it would be
  // without the mark. `truncatedFrom` is the length of the text a caller cut
  // `text` from before handing it here.
  forward?: { maxChars: number; truncatedFrom?: number };
}

// One script's answer for a finding, with whether it decided the finding and was held back.
interface SettledScript {
  finding: MatchResult;
  answer: ScriptAnswer;
  fixed: ActionTaken;
  decides: boolean;
  clamped: boolean;
}

// What a policy script is told about the call a capture came from.
export interface ScriptCall {
  kind: CaptureInput['kind'];
  sourceTool: SourceTool;
  toolName: string | undefined;
  model: string | undefined;
}

// What `captureDeferred` hands back: the decision, and the write held back.
export interface DeferredCapture {
  result: CaptureResult;
  /**
   * Writes the event and findings as `opts.persist` allows ('never' writes
   * nothing; 'with-findings' skips a clean capture). Idempotent; never throws
   * (the write is best effort). A finding whose matched text is in
   * `maskValues` is masked in the stored content whatever its action.
   */
  record(options?: { maskValues?: readonly string[] }): Promise<void>;
}

// What the first half of a capture leaves for the second.
interface EvaluatedCapture {
  decision: CaptureResult;
  excepted: Map<MatchResult, string>;
  exceptionIds: string[];
  timingStartedAt: ReturnType<typeof startTiming> | undefined;
}

export interface PluginRuntime {
  // Enforcement decision + best-effort blocked-detection bookkeeping (the
  // short-lived approve-flow ledger, when a fingerprint key is available);
  // no event write.
  processText(text: string, context?: ScanContext, opts?: DecisionOptions): Promise<CaptureResult>;
  // Decision + persist (event with masked content + N masked findings), as
  // `opts.persist` allows: 'with-findings' skips a clean capture, 'never' every
  // one.
  capture(input: CaptureInput, opts?: CaptureOptions): Promise<CaptureResult>;
  // The same capture in two steps: the decision now (exceptions evaluated and
  // spent, the blocked-detections ledger written, as `capture` does), the event
  // and findings only when `record()` is called, at most once. A caller whose
  // outcome may be "not mine to record" (a helper that declines the prompt and
  // leaves it to the hook) decides first and records only what it acts on.
  captureDeferred(input: CaptureInput, opts?: CaptureOptions): Promise<DeferredCapture>;
  // The detections in `text` whose policy resolves to block or redact, with
  // nothing spent or written (no exception consumed, no ledger row, no event).
  enforcedIn(text: string, context?: ScanContext): Promise<MatchResult[]>;
  // The secret-category detections in `text`, each with the variable it is
  // assigned to, with nothing spent or written.
  secretsIn(text: string, context?: ScanContext): Promise<MatchResult[]>;
  // Fingerprint of the effective ruleset, for scan-ledger invalidation.
  rulesetFingerprint(): Promise<string>;
  // True once the pulled/custom-pack regex rules were dropped mid-process
  // because a scan lost its worker. Anything keyed on `rulesetFingerprint()`
  // must stop writing once this is true — the fingerprint describes a ruleset
  // that is no longer the one running.
  scanIsolationDegraded(): boolean;
  close(): Promise<void>;
}
