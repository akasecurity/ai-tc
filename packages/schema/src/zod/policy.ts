import * as z from 'zod';

import { AllowRuleBundleEntry, AllowRuleMatcher } from './allow-rule.ts';
import { BuiltinPolicyId, KNOWN_BUILTIN_IDS } from './builtin-policy-id.ts';
import { ExceptionBundleEntry } from './exception.ts';
import type { ActionTaken, DetectionCategory, Severity } from './finding.ts';
import {
  ACTION_TAKEN_KEYS,
  ActionTaken as ActionTakenSchema,
  DetectionCategory as DetectionCategorySchema,
} from './finding.ts';
import { PolicyScriptAttachment, PolicyScriptEntry } from './policy-script.ts';
import { POLICY_SCRIPT_LIMITS } from './policy-script-decision.ts';
import { PolicyTarget } from './policy-target.ts';
import { Rule } from './rule.ts';

export const PolicyScope = z.enum(['global', 'repo', 'user']).meta({ id: 'PolicyScope' });
export type PolicyScope = z.infer<typeof PolicyScope>;

// THREE ENFORCEMENT AXES — do not conflate (see also DEFAULT_ACTIONS below):
//   1. CATEGORY — a rule's taxonomy (secret/pii/…); the per-category fallback.
//   2. RULE — a single rule id.
//   3. PACK ("detection", namespace/packId) — the install unit, whose per-pack
//      policy lives on installed_packs.policy_id (a BuiltinPolicyId archetype).
// PolicyTarget can address only a RULE or a CATEGORY — there is deliberately NO
// `{ packId }` variant. The per-PACK assignment is bridged INTO this contract as
// per-RULE policies: the bundle builder (standalone-gateway.getPolicyBundle)
// expands each pack's policy_id into
// one `{ ruleId }`-targeted policy per rule the pack owns, and resolveAction prefers
// a ruleId match over a category match. So per-pack enforcement is expressed here,
// but only via rule ids — a pack is never named directly. Cardinality note: a
// category maps to MANY packs (secret → secrets + secrets-infra) and custom/config
// map to zero, so a single `{ category }` policy can never stand in for a pack.
export { PolicyTarget };

// Which built-in policy ARCHETYPE catalog entry a row is — the axis
// PolicyListItem and PolicyDetail below are keyed on, and the one the
// policy-catalog list port filters by.
export const PolicyKind = z.enum(['builtin', 'custom']).meta({ id: 'PolicyKind' });
export type PolicyKind = z.infer<typeof PolicyKind>;

// Whether a bundle row's target was AUTHORED against this deployment, or is a
// built-in expansion the producer synthesized. A SEPARATE axis from PolicyKind
// above, and it carries its own name for that reason: the two answer different
// questions, and a device-side lock keys on this one, so a shared component
// name would let a consumer read the archetype answer as the provenance answer.
// Declared above `Policy` because `Policy` carries it.
export const PolicyProvenance = z.enum(['builtin', 'authored']).meta({ id: 'PolicyProvenance' });
export type PolicyProvenance = z.infer<typeof PolicyProvenance>;

// The canonical policy shape, and the component named 'Policy'. The local store
// and the wire PolicyBundle use it directly, and it backs the policies contract.
// Carries no scoping columns — a policy is identified by its own id.
export const Policy = z
  .object({
    id: z.guid(),
    scope: PolicyScope,
    target: PolicyTarget,
    action: ActionTakenSchema,
    enabled: z.boolean().default(true),
    customKeywords: z.array(z.string()).optional(),
    // Display name — optional so older policy rows without name still parse.
    // Added for the findings API (policy.name column migration).
    name: z.string().optional(),
    // Whether an AUTHORED policy governs this row's target — not a claim about
    // which row this is. A producer that collapses several rows onto one target
    // must carry the marker onto whichever row survives, or the collapse decides
    // the answer; a survivor may therefore be a built-in expansion still marked
    // 'authored' because an authored sibling targeted the same thing.
    // Optional so an older producer — and an older on-disk cache — still parses;
    // absent reads as 'builtin', which is the behaviour that predates the field.
    //
    // Deliberately NOT `kind`/PolicyKind: that name and that enum answer which
    // built-in archetype catalog entry a policy is, which every catalog surface
    // reads and which a caller may state. This one is a statement the PRODUCER
    // of a bundle makes about a row, and only the bundle builder ever stamps it
    // — the CRUD routes neither accept nor set it.
    //
    // A device consumes this in exactly one direction: an 'authored' policy
    // arriving from a control plane marks the rules it targets as not
    // locally re-assignable. That can only ever ADD a refusal, never relax one,
    // which is what makes it safe to honour from an unsigned cache — the same
    // test `prohibitedModels` passes and `reversibleRuleIds` fails.
    provenance: PolicyProvenance.optional(),
  })
  .meta({ id: 'Policy' });
export type Policy = z.infer<typeof Policy>;

// The built-in policy vocabulary, declared ABOVE PolicyBundle because that
// schema references `RedactFallback` and a `const` is not hoisted — the order
// is load-bearing, not tidiness. The catalog built ON these ids stays below,
// with the rest of M1.
// The ids themselves (KNOWN_BUILTIN_IDS / BuiltinPolicyId) live in
// builtin-policy-id.ts so rule.ts can use them without an import cycle.
export { BuiltinPolicyId, KNOWN_BUILTIN_IDS };

// What a `redact` decision degrades to on a field the host cannot rewrite in
// place (WorkspaceSettings.redactFallback).
//
// An `.extract()` over the built-in ids rather than a fresh `z.enum` of the
// same three strings, for the reason CLAUDE.md §2 gives about the harness
// vocabulary: a subset spelled again is a subset free to drift, and this one
// has to stay inside the action ladder so `strongerAction` can merge a
// control-plane value raise-only without a second rank order being invented.
// 'redact' and 'vault' are excluded because they are the thing that could not
// be carried out; the three that remain are what is left to choose between.
export const RedactFallback = BuiltinPolicyId.extract(['monitor', 'warn', 'block']).meta({
  id: 'RedactFallback',
});
export type RedactFallback = z.infer<typeof RedactFallback>;

// The models an organization approves. `allowlist` refuses a model whose id is not in `approved`.
// The ids are kept as the organization listed them; the consumer folds both sides before comparing
// them, and reads an empty list as no policy. The 1,000-id cap is enforced on parse, so a longer list
// fails the whole bundle rather than this field alone: the device then keeps the bundle it had. A
// control plane validating with this schema cannot send one; the cap bounds what a hand-written
// policy cache can make every check fold.
export const ModelPolicy = z
  .object({
    mode: z.literal('allowlist'),
    approved: z.array(z.string().min(1).max(512)).max(1_000),
  })
  .meta({ id: 'ModelPolicy' });
export type ModelPolicy = z.infer<typeof ModelPolicy>;

/**
 * The smallest tool output cap: two UTF-16 code units always hold a whole first
 * character, so a cut that steps back off a surrogate pair is never empty.
 */
export const TOOL_OUTPUT_FORWARD_MIN_CHARS = 2;

/** The largest tool output, in UTF-16 code units, one forwarded capture may carry. */
export const TOOL_OUTPUT_FORWARD_MAX_CHARS = 65_536;

/** The most repositories one `CaptureSettings` list may name. */
export const CAPTURE_REPOS_MAX = 1_000;

// What an attached machine sends beyond its findings-bearing captures, as its
// organization sets it. Every member is optional and an absent one leaves the
// machine as it is without the block.
//
//   toolOutput        forward tool output with no findings too, cut to `maxChars`;
//                     with `repos`, only output keyed to one of those repositories.
//   reviewValueRepos  the canonical repository keys (`host/owner/repo`) whose
//                     forwarded captures also carry each finding's raw value as a
//                     review value.
//   sessionHold       ask the deployment before each tool call whether the
//                     session is held.
const CaptureRepos = z.array(z.string().min(1).max(512)).max(CAPTURE_REPOS_MAX);

export const CaptureSettings = z
  .object({
    toolOutput: z
      .object({
        maxChars: z
          .number()
          .int()
          .min(TOOL_OUTPUT_FORWARD_MIN_CHARS)
          .max(TOOL_OUTPUT_FORWARD_MAX_CHARS),
        repos: CaptureRepos.optional(),
      })
      .optional(),
    reviewValueRepos: CaptureRepos.optional(),
    sessionHold: z.boolean().optional(),
  })
  .meta({ id: 'CaptureSettings' });
export type CaptureSettings = z.infer<typeof CaptureSettings>;

export const PolicyBundle = z
  .object({
    version: z.string(),
    policies: z.array(Policy),
    // Rules from the installed marketplace packs (snapshotted by the
    // control plane). The plugin registers these in addition to its bundled
    // packs. Optional so older backends — and older on-disk caches — that omit
    // the field still parse; consumers read `bundle.rules ?? []`.
    rules: z.array(Rule).optional(),
    // When true, `rules` IS the complete effective ruleset and the runtime must
    // NOT merge its compiled-in bundled packs — the standalone gateway sets this
    // after reading the user's installed snapshot (installed_packs, enabled
    // packs only), which is how detection updates stay manual: new bundled
    // rules run only after the user applies the pack update. Absent/false keeps
    // the historical composition (bundled packs + rules) — older caches.
    rulesComplete: z.boolean().optional(),
    // Active detection exceptions, evaluation subset only (see
    // ExceptionBundleEntry). Optional so older bundle producers — and older
    // on-disk caches — that omit the field still parse; consumers read
    // `bundle.exceptions ?? []`.
    exceptions: z.array(ExceptionBundleEntry).optional(),
    // Active allow rules, evaluation subset only. Optional so older producers
    // and on-disk caches still parse; consumers read `bundle.allowRules ?? []`.
    allowRules: z.array(AllowRuleBundleEntry).optional(),
    // Rule ids whose pack is assigned a REVERSIBLE archetype (Redact & Vault).
    // A second axis over the same `redact` action, carried beside the policies
    // rather than on them: nothing writes ruleId-targeted policies to disk, so
    // widening Policy itself would change a persisted shape to express something
    // only the in-memory bundle needs. Optional so an older producer — or an
    // older on-disk cache — still parses; consumers read `?? []` and get the
    // pre-existing one-way behaviour, which is the safe direction to default.
    reversibleRuleIds: z.array(z.string()).optional(),
    // Installed pack version, keyed by ruleId, for rules in `rules` that came
    // from a versioned installed pack. Optional so older backends — and older
    // on-disk caches — that omit the field still parse; consumers fall back to
    // the rule's own spec version. NOT the bundle version above — see
    // installedRuleset's ruleVersions for the source of truth.
    ruleVersions: z.record(z.string(), z.string()).optional(),
    // Model ids (the raw `model` string a harness reports, e.g.
    // `claude-opus-4-1`) the tenant has PROHIBITED. The plugin refuses to switch
    // a session onto one (PreModelSwitch), refuses a turn that would run on one
    // (UserPromptSubmit) and refuses a subagent spawn onto one (PreToolUse),
    // wherever the organization governs the event: everywhere on a
    // machine-wide attachment, and only in enrolled repositories on a scoped
    // one (the plugin runtime's `governanceApplies`).
    // Optional so an older backend — and an older on-disk cache — still
    // parses; consumers read `?? []`, which is the unenforced behaviour that
    // predates this field and the safe direction to default.
    //
    // Ids, not display names: the governance decision is keyed on the exact
    // string the harness reports (`model_status_override.versionId` in the
    // control plane), so no name resolution stands between the decision and the
    // comparison.
    prohibitedModels: z.array(z.string()).optional(),
    // Optional so an older backend, and an older on-disk cache, still parses; absent leaves every
    // model approved.
    modelPolicy: ModelPolicy.optional(),
    // What a resolved `redact` becomes on a field the host cannot rewrite, as
    // the ORGANIZATION would have it. Merged raise-only against the device's own
    // `WorkspaceSettings.redactFallback` (see strongerRedactFallback below), so
    // a control plane can tighten a machine and never loosen one — the same
    // direction `mergeRaiseOnly` enforces for policies.
    //
    // Optional so an older backend, and an older on-disk cache, still parses;
    // absent leaves the device's own setting in force, which is the behaviour
    // that predates the field and the safe direction to default.
    redactFallback: RedactFallback.optional(),
    // Optional so an older backend, and an older on-disk cache, still parses; absent sends what
    // the machine sent before the field existed.
    capture: CaptureSettings.optional(),
    // Signed scripts that may decide a finding's action in place of the fixed policy they are
    // attached to. Optional so an older producer, and a reader that predates the field, still
    // parse; the fixed policies above are always present and are what applies when a script
    // cannot decide.
    scripts: z.array(PolicyScriptEntry).max(POLICY_SCRIPT_LIMITS.scripts).optional(),
    // Key ids whose signatures a host must refuse, including on an entry it has cached.
    revokedKeyIds: z.array(z.string().min(1).max(128)).max(100).optional(),
    // Categories in which a script's answer may not be less strict than the fixed action. Optional
    // so an older producer parses; absent locks none beyond secrets, which a host always holds.
    lockedCategories: z.array(DetectionCategorySchema).max(50).optional(),
    customKeywords: z.array(z.string()),
    fetchedAt: z.iso.datetime(),
  })
  .meta({ id: 'PolicyBundle' });
export type PolicyBundle = z.infer<typeof PolicyBundle>;

/**
 * Which bundle fields THIS build understands, as one stable string.
 *
 * Derived from the schema's own keys rather than written by hand. A field added
 * above moves this value with no second edit, which is the entire point: a
 * constant somebody has to remember to bump goes stale on exactly the commit
 * that widened the shape, which is the one commit where it has to be right.
 *
 * It exists because "an older on-disk cache still parses" — said of every
 * optional field above — is only half of what an older cache does. Zod drops a
 * key the schema does not declare, so a body cached by a build that predated a
 * field is missing it, while still carrying the `version` of a served
 * representation that HAD it. The bundle is fetched conditionally, so the
 * control plane answers every later poll with 304 Not Modified and the reader
 * is handed back the same narrowed body: the field can never arrive, however
 * often the device polls and however new the plugin gets. Stamping the cache
 * lets a reader tell a body its own build produced from one an older build
 * narrowed, and pay a single unconditional refetch instead of being told
 * forever that nothing has changed.
 *
 * NESTED KEYS ARE INCLUDED, and the top level alone would not have been enough.
 * `Policy` and `ExceptionBundleEntry` are plain objects, so Zod narrows them
 * exactly as it narrows the bundle — while `policies` and `exceptions` stay one
 * unchanged key each. A build that widens `Policy` therefore moves no top-level
 * key, its stamp reads as a match, and the same 304 replays the same narrowed
 * policies: the identical trap one level down. `Policy.provenance` is the
 * worked example, and it decides whether a device may locally re-assign a rule
 * the deployment has authored.
 *
 * `PolicyTarget` is walked through its UNION MEMBERS for the same reason, and
 * it is the easiest of the three to overlook: `policies.target` is one key
 * whatever the target holds, so widening either member moves nothing the other
 * walks see. The comment above this schema records that a `{ packId }` variant
 * was considered and expressed as per-rule policies instead — the kind of
 * decision that gets revisited, which is exactly when this would matter.
 *
 * `Rule` is deliberately absent. It is a `strictObject`, so a widened rule
 * fails the parse outright instead of being narrowed in silence — a loud
 * failure needs no stamp to detect it.
 *
 * Keys, not their types. Fields here get ADDED; a field retyped under an
 * unchanged name at a depth this does not walk is not a case it separates, and
 * claiming otherwise would make it read as a schema checksum, which it is not.
 */
export const POLICY_BUNDLE_SHAPE_ID: string = [
  ...Object.keys(PolicyBundle.shape),
  ...Object.keys(Policy.shape).map((key) => `policies.${key}`),
  ...PolicyTarget.options
    // `shape` GUARDED, and the guard is the load-bearing half. This expression
    // runs at module load in a package every hook script bundles, so a union
    // member that is not a plain object would not merely go unstamped — it
    // would throw on import and take every hook with it, which is the one thing
    // this plugin may never do. A non-object member contributes nothing here
    // and is a deliberate gap for whoever adds one to close.
    .flatMap((member) => ('shape' in member ? Object.keys(member.shape) : []))
    .map((key) => `policies.target.${key}`),
  ...Object.keys(ExceptionBundleEntry.shape).map((key) => `exceptions.${key}`),
  ...Object.keys(AllowRuleBundleEntry.shape).map((key) => `allowRules.${key}`),
  ...new Set(
    AllowRuleMatcher.options
      .flatMap((member) => Object.keys(member.shape))
      .map((key) => `allowRules.matcher.${key}`),
  ),
  ...Object.keys(ModelPolicy.shape).map((key) => `modelPolicy.${key}`),
  ...Object.keys(CaptureSettings.shape).map((key) => `capture.${key}`),
  ...Object.keys(PolicyScriptEntry.shape).map((key) => `scripts.${key}`),
  ...Object.keys(PolicyScriptAttachment.shape).map((key) => `scripts.attachments.${key}`),
]
  .sort()
  .join(',');

// Enforcement-coverage denominators use this, NOT DEFAULT_ACTIONS: 'config'
// findings only observe (see above), so a config policy can never be "covered"
// by enforcement and would permanently drag the coverage % down. Derived by
// exclusion so a new enforceable category extends coverage automatically.
export const OBSERVE_ONLY_CATEGORIES: readonly DetectionCategory[] = ['config'];
export const ENFORCEABLE_CATEGORIES: readonly DetectionCategory[] =
  DetectionCategorySchema.options.filter((c) => !OBSERVE_ONLY_CATEGORIES.includes(c));

// Highest static severity each category's rules can emit (from the bundled rule
// packs). Used ONLY by the cold-start severity floor below — NOT per-instance risk.
export const CATEGORY_PEAK_SEVERITY: Record<DetectionCategory, Severity> = {
  secret: 'critical',
  financial: 'critical', // core-financial/credit-card
  code_flaw: 'critical',
  pii: 'high',
  phi: 'high',
  custom: 'high', // user-defined; conservative
  code_context: 'low',
  config: 'low', // observe-only; floors to monitor regardless
};

// Cold-start floor: with NO evidence to judge genuineness, a category whose
// rules can emit critical/high must at least surface (warn); low/medium-only or
// observe-only categories log (monitor).
export function severityFloorPolicy(category: DetectionCategory): 'warn' | 'monitor' {
  if (OBSERVE_ONLY_CATEGORIES.includes(category)) return 'monitor';
  const peak = CATEGORY_PEAK_SEVERITY[category];
  return peak === 'critical' || peak === 'high' ? 'warn' : 'monitor';
}

export function severityFloorPosture(): Record<DetectionCategory, 'warn' | 'monitor'> {
  const out = {} as Record<DetectionCategory, 'warn' | 'monitor'>;
  for (const c of DetectionCategorySchema.options) out[c] = severityFloorPolicy(c);
  return out;
}

// ─── M1: Built-in policy catalog (read-only) ────────────────────────────────

// Display order of the built-in catalog. Aliases the canonical id set (already
// declared least → most restrictive) so display order can never drift from
// membership; kept as a named export for call sites that read it as display order.
export const BUILTIN_ORDER: readonly BuiltinPolicyId[] = KNOWN_BUILTIN_IDS;

// Name/description/action for each built-in archetype, keyed by id. The
// `Record<BuiltinPolicyId, …>` constraint forces this to stay exhaustive with
// KNOWN_BUILTIN_IDS, so adding a builtin is a single coordinated edit (id set +
// this spec) rather than three synchronized literals.
//
// `reversible` is a SECOND axis over the same enforcement action, not a third
// action. Two archetypes share `action: 'redact'` and differ only in what
// happens to the value that was stripped: Redact destroys it one-way, Redact &
// Vault keeps a recoverable encrypted copy under ~/.aka and leaves a pointer in
// its place. Modelling it here rather than as a fifth ActionTaken is deliberate
// — ActionTaken is a stored column and a wire enum switched on by if/else-if
// chains with no exhaustiveness check, so a new member falls through to allow;
// a new BuiltinPolicyId is caught by this Record at compile time.
//
// Declared with `as const satisfies` rather than a type ANNOTATION. The
// annotation widened `reversible` to `boolean`, which erased at the type level
// exactly the fact CategoryPolicyId is derived from — so the narrowing below
// compiled to the full union and enforced nothing. `satisfies` keeps the
// exhaustiveness check this comment relies on while preserving the literals.
const BUILTIN_POLICY_SPECS = {
  monitor: {
    name: 'Monitor',
    action: 'log',
    reversible: false,
    description: 'Log every match for audit. The request is allowed through untouched.',
  },
  warn: {
    name: 'Warn',
    action: 'warn',
    reversible: false,
    description: 'Allow the request, but warn the user inline before it is sent.',
  },
  redact: {
    name: 'Redact',
    action: 'redact',
    reversible: false,
    description:
      'Strip the matched value from the request and destroy it, then continue. What was ' +
      'removed cannot be recovered.',
  },
  vault: {
    name: 'Redact & Vault',
    action: 'redact',
    reversible: true,
    description:
      'Strip the matched value from the request and keep an encrypted, recoverable copy in ' +
      'the local vault, leaving a pointer in its place. Needs the vault consent granted under ' +
      'Settings; without it this behaves as Redact.',
  },
  block: {
    name: 'Block',
    action: 'block',
    reversible: false,
    description: 'Refuse the request entirely whenever any rule in this detection matches.',
  },
} as const satisfies Record<
  BuiltinPolicyId,
  { name: string; description: string; action: ActionTaken; reversible: boolean }
>;

// The archetypes that carry reversibility, derived AT THE TYPE LEVEL from the
// specs above. This is what makes CategoryPolicyId a real narrowing rather than
// an alias for the full union.
type ReversibleBuiltinId = {
  [K in BuiltinPolicyId]: (typeof BUILTIN_POLICY_SPECS)[K]['reversible'] extends true ? K : never;
}[BuiltinPolicyId];

/** A policy id the per-CATEGORY axis can express — every archetype but the reversible ones. */
export type CategoryExpressibleId = Exclude<BuiltinPolicyId, ReversibleBuiltinId>;

// Maps the palette BuiltinPolicyId (monitor/warn/redact/block) to the ActionTaken
// enum actually stored on policies.action (warn/redact/block/allow/log).
// monitor -> log; warn/redact/block are identity. Derived from
// BUILTIN_POLICY_SPECS so the mapping can never drift from the catalog.
export function builtinPolicyToAction(id: BuiltinPolicyId): ActionTaken {
  return BUILTIN_POLICY_SPECS[id].action;
}

// ─── The one enforcement-strength ladder ────────────────────────────────────
//
// WEAKEST → STRONGEST, each stored action exactly once. Three private copies of
// this ordering existed before it was named here (a worst-first array in the
// runtime's decision collapse, an identical one in the posture differ, and a
// rank map in the attached-mode merge); they are the same fact and now derive
// from this.
//
// Built in two halves rather than listed, for the reason the catalog itself is:
//
//   1. The PALETTE half is `KNOWN_BUILTIN_IDS` mapped through the catalog's own
//      `builtinPolicyToAction`, so a change to an archetype's action moves the
//      ladder with it. The mapping is MANY-TO-ONE — 'redact' and 'vault' share
//      `action: 'redact'` and differ only on the reversibility axis — so the
//      Set dedupe is load-bearing, not tidying: a repeated rung would make
//      `indexOf` answer with the first and leave the second unreachable.
//   2. Everything ActionTaken carries that the palette cannot express sits
//      BELOW the palette, derived by set difference rather than listed. That
//      keeps the ladder total over the enum BY CONSTRUCTION, and it means an
//      ActionTaken member added later lands at the weakest rung — where it
//      cannot quietly outrank enforcement nobody has ranked it against.
//
// Today that is ['allow', 'log', 'warn', 'redact', 'block'].
const PALETTE_WEAKEST_FIRST: readonly ActionTaken[] = [
  ...new Set(KNOWN_BUILTIN_IDS.map(builtinPolicyToAction)),
];

const BELOW_PALETTE: readonly ActionTaken[] = ACTION_TAKEN_KEYS.filter(
  (action) => !PALETTE_WEAKEST_FIRST.includes(action),
);

export const ACTION_STRENGTH_ORDER: readonly ActionTaken[] = [
  ...BELOW_PALETTE,
  ...PALETTE_WEAKEST_FIRST,
];

/**
 * How strong an action is; higher is more restrictive. Index into
 * ACTION_STRENGTH_ORDER, so it moves with the catalog.
 *
 * Takes `string`, not `ActionTaken`, deliberately: an action can arrive from a
 * store column with no enum constraint, and an unrecognised one must rank BELOW
 * every real action (-1) rather than throw or be coerced. A comparison against
 * an unknown then reads "weaker than anything", which is the only answer that
 * cannot silently license enforcement the value never asked for.
 */
export function actionRank(action: string): number {
  return ACTION_STRENGTH_ORDER.indexOf(action as ActionTaken);
}

/** Whether `action` is at least as restrictive as `floor`. */
export function isActionAtLeast(action: string, floor: ActionTaken): boolean {
  return actionRank(action) >= actionRank(floor);
}

/** The stronger of two actions. */
export function strongerAction(a: ActionTaken, b: ActionTaken): ActionTaken {
  return actionRank(a) >= actionRank(b) ? a : b;
}

/**
 * The stronger of a device's own redact fallback and the one its organization
 * ships — raise-only, so an attached machine can be tightened by a control
 * plane and never loosened by one.
 *
 * Compared through `builtinPolicyToAction` on the ladder above rather than by a
 * rank order written here. A second ordering over the same three ids is the
 * drift that comment describes, and it would be invisible: every value in this
 * enum is also a `BuiltinPolicyId`, so a hand-written rank that disagreed would
 * still typecheck and still return something plausible.
 *
 * A tie keeps the local value. That matters only for identity — both ids
 * resolve to the same action either way.
 */
export function strongerRedactFallback(
  local: RedactFallback,
  remote: RedactFallback | undefined,
): RedactFallback {
  if (remote === undefined) return local;
  const localAction = builtinPolicyToAction(local);
  return localAction === strongerAction(localAction, builtinPolicyToAction(remote))
    ? local
    : remote;
}

/**
 * The weakest built-in archetype whose action is at least `floor` — the inverse
 * of `builtinPolicyToAction`, used to state a per-detection floor in the terms
 * the user actually picks from.
 *
 * Walks KNOWN_BUILTIN_IDS in its declared least → most order and takes the
 * first match, so 'redact' wins over 'vault' where both satisfy the floor: the
 * two share an action and differ only on custody, and a floor is a statement
 * about ENFORCEMENT, never a demand that a value be retained. Returns 'block'
 * when nothing satisfies the floor, which cannot happen while 'block' is the
 * strongest archetype but keeps the function total.
 */
export function weakestBuiltinAtLeast(floor: ActionTaken): BuiltinPolicyId {
  return (
    KNOWN_BUILTIN_IDS.find((id) => isActionAtLeast(builtinPolicyToAction(id), floor)) ?? 'block'
  );
}

/**
 * What a connected control plane imposes on ONE installed pack ("detection").
 *
 * Computed by the local store — it needs the machine's settings and its rule
 * snapshot — and then read by surfaces that never touch the store: the pack
 * picker greys out what is below the floor, the list marks what the
 * organization decided. Declared HERE because it is the whole of what crosses
 * between them, and a second declaration on the far side would agree only for
 * as long as someone kept it agreeing — a field added to one side compiles on
 * both while the other quietly drops it.
 *
 * The absence of a constraint is `null` at every call site, never a member of
 * this shape: a machine nothing manages has no floor, and modelling that as a
 * floor of Monitor would put an organizational statement on screen where the
 * organization made none.
 */
export const PackPolicyFloor = z
  .object({
    /**
     * The weakest archetype the device may assign. Stated as a BuiltinPolicyId
     * rather than a raw ActionTaken because that is the vocabulary the user
     * picks from — a floor a UI cannot name is one it cannot explain.
     */
    floor: BuiltinPolicyId,
    /**
     * True when the organization AUTHORED a policy governing this pack rather
     * than stating a minimum: it gave the answer, so the pack is not
     * re-assignable locally in either direction.
     */
    locked: z.boolean(),
  })
  // Deliberately NO `.meta({ id })`, for the reason the vault shapes carry: an
  // id registers the schema globally and a swagger setup emits it as an OpenAPI
  // component. This is what an attached DEVICE computes for itself from a bundle
  // it already holds — no route serves it, so publishing it would advertise a
  // component the API never returns.
  .describe('PackPolicyFloor');
export type PackPolicyFloor = z.infer<typeof PackPolicyFloor>;

// The archetypes a per-CATEGORY policy row can actually express.
//
// That row stores an ActionTaken — the enforcement verb alone — so an archetype
// whose meaning also depends on the reversibility axis cannot survive the trip:
// it would be written as its bare action and the other half silently dropped.
// Derived from the specs rather than listed, so a future reversible archetype is
// excluded automatically instead of being remembered.
//
// The PACK axis (installed_packs.policy_id) stores the BuiltinPolicyId itself and
// therefore carries every archetype; this narrowing applies only to the category
// fallback and to anything that feeds it.
export const CATEGORY_EXPRESSIBLE_IDS = KNOWN_BUILTIN_IDS.filter(
  (id) => !BUILTIN_POLICY_SPECS[id].reversible,
) as readonly CategoryExpressibleId[];

// The archetypes that axis CANNOT express — the complement, also derived, so the
// two together are exhaustive by construction.
export const CATEGORY_INEXPRESSIBLE_IDS = KNOWN_BUILTIN_IDS.filter(
  (id) => BUILTIN_POLICY_SPECS[id].reversible,
) as readonly BuiltinPolicyId[];

/**
 * A policy id valid on the per-CATEGORY axis. Rejects an archetype that axis
 * cannot store, rather than accepting it and writing something weaker — which
 * is the failure this exists to prevent: a caller asking for Redact & Vault and
 * silently getting plain Redact, with nothing recording that the choice was
 * downgraded.
 */
export const CategoryPolicyId = z
  // The element type is the DERIVED narrow union, not BuiltinPolicyId. Casting
  // to the wide one re-declared every member as the whole union, so `z.infer`
  // gave back the full set and `writeStandingSecretPosture('vault')` compiled
  // clean while the runtime refused it.
  .enum(CATEGORY_EXPRESSIBLE_IDS as [CategoryExpressibleId, ...CategoryExpressibleId[]])
  .meta({ id: 'CategoryPolicyId' });
export type CategoryPolicyId = z.infer<typeof CategoryPolicyId>;

// Whether a built-in archetype keeps the value it strips. The companion to
// builtinPolicyToAction on the second axis: `action` says what happens to the
// REQUEST, this says what happens to the VALUE. Derived from the same specs so
// the two can never disagree about an id.
export function builtinPolicyIsReversible(id: BuiltinPolicyId): boolean {
  return BUILTIN_POLICY_SPECS[id].reversible;
}

// The reversibility a PACK's assigned built-in policy resolves to — the exact
// companion of policyIdToAction below, and unknown/unassigned coalesces the same
// way (to DEFAULT_PACK_POLICY_ID, which is not reversible). Every consumer
// resolves through this, so a detection's Redact-vs-Redact & Vault choice reads
// identically on every surface.
export function policyIdIsReversible(policyId: string | null | undefined): boolean {
  const parsed = BuiltinPolicyId.safeParse(policyId ?? DEFAULT_PACK_POLICY_ID);
  const id: BuiltinPolicyId = parsed.success ? parsed.data : DEFAULT_PACK_POLICY_ID;
  return builtinPolicyIsReversible(id);
}

// The per-CATEGORY enforcement FALLBACK (axis 1). Used when no more-specific
// policy applies to a finding's rule. Precedence at enforcement: a per-rule
// policy (synthesized from an ASSIGNED pack's policy_id, or an explicit ruleId
// policy) wins over a per-category policy, which wins over this fallback. An
// unassigned pack synthesizes no per-rule policy on the live path, so its rules
// follow the category row — seeded at Monitor — and this fallback applies only
// where a category has no row at all.
//
// The severity floor (observe-first), routed through the single catalog mapper
// so the monitor->log translation lives in exactly one place
// (builtinPolicyToAction). severityFloorPolicy returns 'warn'|'monitor', both
// valid BuiltinPolicyId, so this is total over every DetectionCategory.
export const DEFAULT_ACTIONS: Record<DetectionCategory, ActionTaken> = Object.fromEntries(
  DetectionCategorySchema.options.map((c) => [c, builtinPolicyToAction(severityFloorPolicy(c))]),
) as Record<DetectionCategory, ActionTaken>;

// ─── Merging a cached tenant bundle over the local one, raise-only ───────────

// ruleId -> category for every rule the caller can resolve. A policy whose
// category can't be resolved this way is left unclamped rather than guessed
// at, so every source that can name a rule id has to be represented here — a
// rule missing from this map has NO floor at all.
//
// THREE TIERS, WEAKEST TRUST FIRST, because later writes win an id collision:
//
//   1. `wireRules` — the untrusted organization bundle. Seeded first so it
//      still supplies a floor for marketplace rule ids nothing else has heard
//      of, while never overriding a tier below it.
//   2. `localRules` — the device's own installed packs. More trustworthy than
//      the wire (nothing remote wrote them) and less than compiled-in. Without
//      them a locally installed marketplace rule resolves to no category, so a
//      remote `{ ruleId, action: 'allow' }` targeting it passes UNCLAMPED.
//   3. `compiledRules` — compiled into the caller's own build, so it anchors
//      the clamp whatever anyone else claims. Taken as a plain array rather
//      than read from a registry here, because this package must not depend on
//      whatever holds the compiled-in packs; the caller (e.g. `bundledDetections()`
//      in @akasecurity/plugin-sdk, flattened to its rules) supplies them.
//      REQUIRED, unlike the two tiers above it: schema cannot reach the
//      compiled-in inventory itself, so the caller owns this anchor, and a
//      caller that forgot it is a caller with no floor at all rather than one
//      merely missing the marketplace rules the wire and local tiers cover —
//      `undefined` stops compiling instead of silently degrading to `[]`. The
//      one production caller is `@akasecurity/plugin-runtime`'s attached
//      gateway, which passes every bundled rule flattened.
//
// Tier 1 losing to tiers 2 and 3 is the load-bearing part: the wire rules come
// from the SAME unsigned bundle this clamp exists to defend against, so a
// tampered bundle must not be able to redeclare a known rule's category to pick
// its own floor — e.g. moving `secrets/aws-access-key` from `secret` to
// `code_context` (floor warn -> log) and pairing that with a ruleId-targeted
// `allow` policy to slip a real secret past at only 'log'.
//
// The three arrays are separate PARAMETERS rather than one pre-concatenated
// list on purpose: the order is a security property, and a single argument
// would let a call site pass `[...local, ...wire, ...compiled]` — which reads
// just as naturally and silently inverts the trust order above.
export function ruleCategoryMap(
  wireRules: PolicyBundle['rules'],
  localRules: PolicyBundle['rules'],
  compiledRules: readonly Rule[],
): Map<string, DetectionCategory> {
  const map = new Map<string, DetectionCategory>();
  for (const rule of wireRules ?? []) map.set(rule.id, rule.category);
  for (const rule of localRules ?? []) map.set(rule.id, rule.category);
  for (const rule of compiledRules) map.set(rule.id, rule.category);
  return map;
}

/**
 * The key a policy resolves under, matching how the runtime indexes them.
 *
 * The runtime keeps ruleId-targeted and category-targeted policies in two
 * SEPARATE indexes and consults the rule one first, so the two namespaces must
 * stay distinct here too — collapsing them would let a category policy and a
 * ruleId policy contend for one slot and silently drop one.
 */
function policyKey(policy: Policy): string {
  return 'ruleId' in policy.target
    ? `rule:${policy.target.ruleId}`
    : `category:${policy.target.category}`;
}

/** The compiled-in floor for a policy's resolved category, or null if unknown. */
function floorFor(
  policy: Policy,
  categoryByRuleId: Map<string, DetectionCategory>,
): ActionTaken | null {
  const category =
    'category' in policy.target
      ? policy.target.category
      : categoryByRuleId.get(policy.target.ruleId);
  return category === undefined ? null : DEFAULT_ACTIONS[category];
}

/**
 * The stronger of two actions; either may be absent.
 *
 * A thin null-tolerant wrapper over `strongerAction`, and the absence is the
 * whole reason it exists: "no floor at all" and "the weakest floor" are
 * different answers here — an unresolvable rule id gets the first — and
 * spelling the first as `'allow'` would clamp against a floor nobody set.
 */
function strongerOf(a: ActionTaken | null, b: ActionTaken | null): ActionTaken | null {
  if (a === null) return b;
  if (b === null) return a;
  return strongerAction(a, b);
}

/**
 * Merge the cached TENANT bundle's policies over the LOCAL bundle's, raise-only.
 *
 * The cached bundle is read from disk with no signature or provenance check,
 * so `remotePolicies` is HOSTILE input: a compromised control plane or a
 * tampered cache file must not be able to use a policy to REDUCE enforcement,
 * either below the compiled-in default for its category or below what the
 * user's own local bundle already enforces. Raising is unaffected.
 *
 * ⚠ This is the one place a correct-looking merge silently produces WEAKER
 * enforcement, because of how a resolver consumes the result. It indexes
 * policies FIRST-WRITE-WINS (plugin-sdk's `policy-resolver.ts`,
 * `createPolicyResolver`: it walks `bundle.policies` in order and only `set`s
 * a key — its `byRule` or `byCategory` map — it does not already have; the
 * runtime's `ensureInitialized` rebuilds this resolver on every bundle
 * change). So a naive `[...remote, ...local]` concatenation hands the remote
 * side precedence for every contended target — and a remote policy that is
 * weaker than the user's LOCAL policy but still at or above the compiled-in
 * DEFAULT_ACTIONS floor passes a clamp written against that floor while
 * quietly downgrading real enforcement. Concretely: local says `block` for
 * `secret`, the default floor is `warn`, the remote side says `warn` —
 * floor-clamping alone sees nothing wrong, and the device stops blocking
 * secrets.
 *
 * So the merge does not rely on order at all. It resolves each contended target
 * to the STRONGER of the two sides and emits exactly ONE policy per key, which
 * makes the result correct under first-write-wins whatever order it is read in.
 * The floor clamp is still applied on top, for targets only the remote side declares.
 *
 * ⚠ AND THE SAME BUG REACHES ACROSS THE TWO NAMESPACES, where "contended
 * target" does not model it. `policyKey` keeps `rule:` and `category:`
 * distinct because the resolver keeps two maps — but it does not treat them
 * as independent: `actionFor` consults `byRule` FIRST and returns
 * unconditionally when it has an entry, so a ruleId policy outranks the
 * category policy that would otherwise cover that rule. Two policies on
 * different keys therefore never meet in the comparison below while one still
 * overrides the other in practice: local `{ category: 'secret', action:
 * 'block' }` + remote `{ ruleId: 'aka.secret.aws-access-key', action: 'allow'
 * }` both survive, and the device stops blocking AWS keys.
 *
 * The compiled-in floor cannot catch that on its own, and not by accident:
 * DEFAULT_ACTIONS is derived from `severityFloorPolicy`, which only ever returns
 * 'warn' or 'monitor'. The floor is NEVER 'redact' or 'block', so every local
 * block/redact policy sits strictly above it and a floor-only clamp is blind to
 * exactly the strongest enforcement the user has. So a remote ruleId policy is
 * clamped to the stronger of the compiled-in floor and whatever the LOCAL
 * bundle's category policy enforces for that rule's category — the raise-only
 * rule stated against what the device EFFECTIVELY enforces, not against the one
 * key that happens to match.
 *
 * Disabled policies are carried through untouched, after the merged set: the
 * resolver skips them when indexing, so they cannot affect resolution, and
 * dropping them would silently discard state the user can re-enable.
 */
export function mergeRaiseOnly(
  localPolicies: Policy[],
  remotePolicies: Policy[],
  categoryByRuleId: Map<string, DetectionCategory>,
): Policy[] {
  const merged = new Map<string, Policy>();
  const disabled: Policy[] = [];

  // What the TENANT enforces per CATEGORY, already clamped to the compiled-in
  // floor. Computed before either loop so no ordering within either side can
  // change it, and the exact mirror of `localCategoryAction` below: each side's
  // category policies floor the OTHER side's ruleId policies, because a ruleId
  // policy is the one that wins at resolution time and so is the one able to
  // undercut a category policy sitting on a different key.
  const remoteCategoryAction = new Map<DetectionCategory, ActionTaken>();
  for (const policy of remotePolicies) {
    if (!policy.enabled) continue;
    if (!('category' in policy.target)) continue;
    // First-write-wins, matching how the runtime would index these.
    if (remoteCategoryAction.has(policy.target.category)) continue;
    const floor = floorFor(policy, categoryByRuleId);
    remoteCategoryAction.set(
      policy.target.category,
      floor !== null && !isActionAtLeast(policy.action, floor) ? floor : policy.action,
    );
  }

  // Local first: it is the trusted side, and first-write-wins within one side
  // reproduces the runtime's own precedence for duplicate targets.
  for (const policy of localPolicies) {
    if (!policy.enabled) {
      disabled.push(policy);
      continue;
    }
    const key = policyKey(policy);
    if (merged.has(key)) continue;
    // Raise a local ruleId policy to whatever the control plane enforces for that
    // rule's category. Without this, every enabled installed pack the user
    // never assigned a policy to — `installed_packs.policy_id` NULL, which
    // `policyIdToAction` coalesces to Monitor, i.e. 'log' — emits a ruleId
    // policy on a key the remote category policy never contends for, and
    // wins at resolution. The device's own untouched packs would silently
    // reduce the remote `secret -> block` to log-only.
    //
    // A local policy already STRONGER than the remote one is left exactly as it
    // is: raising is always allowed, and clamping it down to the remote one's
    // action would be this same bug reversed. Category-targeted local policies
    // need nothing here — they share a key with the remote one and are settled by
    // the stronger-wins comparison below.
    let remoteFloor: ActionTaken | null = null;
    if ('ruleId' in policy.target) {
      const category = categoryByRuleId.get(policy.target.ruleId);
      // An unresolvable ruleId gets no floor rather than a guessed one — same
      // rule as `floorFor`.
      if (category !== undefined) remoteFloor = remoteCategoryAction.get(category) ?? null;
    }
    merged.set(
      key,
      remoteFloor !== null && !isActionAtLeast(policy.action, remoteFloor)
        ? { ...policy, action: remoteFloor }
        : policy,
    );
  }

  // What the LOCAL bundle enforces per category, snapshotted while `merged`
  // still holds local policies ONLY. Raise-only is defined against the local
  // bundle, so a remote policy folded in below must never become another
  // policy's floor — and reading this out of `merged` inside the loop would let
  // exactly that happen, depending on array order.
  const localCategoryAction = new Map<DetectionCategory, ActionTaken>();
  for (const policy of merged.values()) {
    if ('category' in policy.target) localCategoryAction.set(policy.target.category, policy.action);
  }

  for (const policy of remotePolicies) {
    if (!policy.enabled) {
      disabled.push(policy);
      continue;
    }
    const key = policyKey(policy);
    // Clamp the remote policy to the compiled-in floor first — this is what
    // covers a target the local bundle never declared.
    const floor = floorFor(policy, categoryByRuleId);
    // …then raise that floor to whatever the local bundle enforces for the
    // rule's CATEGORY. Only ruleId policies need this: they are the side that
    // wins at resolution time, so they are the side that can override a
    // category policy sitting on a different key. A category policy is already
    // covered by the contended-key comparison below, and a ruleId whose
    // category cannot be resolved gets no local floor rather than a guessed one
    // — same rule as `floorFor`.
    let localFloor: ActionTaken | null = null;
    if ('ruleId' in policy.target) {
      const category = categoryByRuleId.get(policy.target.ruleId);
      if (category !== undefined) localFloor = localCategoryAction.get(category) ?? null;
    }
    const effectiveFloor = strongerOf(floor, localFloor);
    const clamped =
      effectiveFloor !== null && !isActionAtLeast(policy.action, effectiveFloor)
        ? { ...policy, action: effectiveFloor }
        : policy;

    const existing = merged.get(key);
    if (existing === undefined) {
      merged.set(key, clamped);
      continue;
    }
    // Contended target: the STRONGER side wins. This is the raise-only rule
    // stated against the local policy rather than against the default floor,
    // which is the half a floor-only clamp misses.
    if (actionRank(clamped.action) > actionRank(existing.action)) {
      merged.set(key, clamped);
    }
  }

  return [...merged.values(), ...disabled];
}

// Locked catalog of the 4 built-in policy archetypes — the single source of truth
// for the local policy-catalog read port. Each entry's `id` is derived from
// its record key, never re-declared.
export const BUILTIN_POLICIES: Record<
  BuiltinPolicyId,
  {
    id: BuiltinPolicyId;
    name: string;
    description: string;
    action: ActionTaken;
    reversible: boolean;
  }
> = Object.fromEntries(
  KNOWN_BUILTIN_IDS.map((id) => [id, { id, ...BUILTIN_POLICY_SPECS[id] }]),
) as Record<
  BuiltinPolicyId,
  {
    id: BuiltinPolicyId;
    name: string;
    description: string;
    action: ActionTaken;
    reversible: boolean;
  }
>;

// The "Actively redact" onboarding preset: a per-category built-in policy id
// for every detection category, written as real policy rows via
// applyCategoryPosture.
export const FULL_ENFORCEMENT_POSTURE: Record<DetectionCategory, BuiltinPolicyId> = {
  secret: 'block',
  pii: 'redact',
  financial: 'redact',
  phi: 'redact',
  code_flaw: 'warn',
  custom: 'warn',
  code_context: 'warn',
  config: 'warn',
};

// The default built-in policy for a PACK ("detection") that has no explicit
// assignment (installed_packs.policy_id IS NULL). The whole product treats an
// unassigned detection as Monitor (log-only): the dashboards render it
// (dashboard-ui PLACEHOLDER_POLICY), the local store coalesces to it, and
// every enforcement path resolves an unassigned pack to it. This is the
// single source of that default so no caller can drift.
export const DEFAULT_PACK_POLICY_ID: BuiltinPolicyId = 'monitor';

// The enforcement ActionTaken a PACK's assigned built-in policy resolves to
// (monitor→log, warn→warn, redact→redact, block→block). This is the ONE
// authoritative mapping from the per-PACK policy axis (installed_packs.policy_id,
// a BuiltinPolicyId string) to an enforcement action — every consumer (e.g.
// persistence installedRuleset) resolves through it,
// so a detection's Monitor/Warn/Redact/Block choice resolves
// identically everywhere. A NULL/undefined/unknown id coalesces to the
// monitor-by-default posture (DEFAULT_PACK_POLICY_ID). NOTE: this is the PACK
// axis; it is deliberately distinct from DEFAULT_ACTIONS, which is the per-CATEGORY
// fallback. See PolicyTarget / DEFAULT_ACTIONS for how the axes relate.
/**
 * A per-pack policy id as a USER reads it — the archetype's NAME from this
 * catalog. The display sibling of policyIdToAction and policyIdIsReversible,
 * coalescing identically: an unassigned pack reads as the catalog default, and
 * an id the catalog does not carry (a custom policy) is returned verbatim
 * rather than misreported as a built-in — least of all as Monitor, which would
 * read as log-only for a policy that may block.
 *
 * It lives here because four surfaces render this one value — `aka detections`,
 * and the three plugins' detection tables — and each had its own copy of the
 * resolver. That is the same defect this catalog exists to prevent, one level
 * down: a change to the coalescing rule or the custom-id fallback would have to
 * land in four files, with nothing checking that it did.
 */
export function policyDisplayName(policyId: string | null | undefined): string {
  const id = policyId ?? DEFAULT_PACK_POLICY_ID;
  const parsed = BuiltinPolicyId.safeParse(id);
  return parsed.success ? BUILTIN_POLICIES[parsed.data].name : id;
}

export function policyIdToAction(policyId: string | null | undefined): ActionTaken {
  const parsed = BuiltinPolicyId.safeParse(policyId ?? DEFAULT_PACK_POLICY_ID);
  const id: BuiltinPolicyId = parsed.success ? parsed.data : DEFAULT_PACK_POLICY_ID;
  return BUILTIN_POLICIES[id].action;
}

export const UsedByItem = z
  .object({
    id: z.string(),
    name: z.string(),
    ruleCount: z.number().int().nonnegative(),
    enabled: z.boolean(),
  })
  .meta({ id: 'UsedByItem' });
export type UsedByItem = z.infer<typeof UsedByItem>;

export const PolicyListItem = z
  .object({
    id: z.string(),
    kind: PolicyKind,
    name: z.string(),
    enabled: z.boolean(),
    usedByCount: z.number().int().nonnegative(),
  })
  .meta({ id: 'PolicyListItem' });
export type PolicyListItem = z.infer<typeof PolicyListItem>;

// The built-in policy catalog as a list. Lives here, beside the item shape it
// wraps, because the local store's policy-catalog port returns exactly this —
// see `getPolicyList` in @akasecurity/persistence.
export const ListPoliciesResponse = z
  .object({ items: z.array(PolicyListItem) })
  .meta({ id: 'ListPoliciesResponse' });
export type ListPoliciesResponse = z.infer<typeof ListPoliciesResponse>;

export const PolicyDetail = z
  .object({
    specVersion: z.literal(1),
    id: z.string(),
    kind: PolicyKind,
    name: z.string(),
    enabled: z.boolean(),
    description: z.string(),
    usedBy: z.array(UsedByItem),
  })
  .meta({ id: 'PolicyDetail' });
export type PolicyDetail = z.infer<typeof PolicyDetail>;

export const PolicyStatsResponse = z
  .object({
    policies: z.number().int().nonnegative(),
    builtin: z.number().int().nonnegative(),
    custom: z.number().int().nonnegative(),
    detectionsGoverned: z.number().int().nonnegative(),
  })
  .meta({ id: 'PolicyStatsResponse' });
export type PolicyStatsResponse = z.infer<typeof PolicyStatsResponse>;
