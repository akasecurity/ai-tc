import type {
  ActionTaken,
  PolicyScriptAttachment,
  PolicyScriptContext,
  PolicyScriptDecision,
  PolicyScriptEntry,
  PolicyScriptKeySet,
  PolicyScriptNoVerdictReason,
} from '@akasecurity/schema';
import { POLICY_SCRIPT_LIMITS, PolicyScriptResult } from '@akasecurity/schema';

import type { ScriptHealth } from './health.ts';
import { verifyScriptEntry } from './verify.ts';

/** What running one script over one context came to. */
export type PolicyScriptRun = (
  | { ok: true; value: unknown }
  | {
      ok: false;
      reason: Extract<
        PolicyScriptNoVerdictReason,
        'timeout' | 'memory' | 'error' | 'malformed' | 'sandbox_unavailable'
      >;
    }
) & {
  /** Time the script itself took, not counting the sandbox's start. */
  durationMs: number;
};

/** Runs a script's source over a context. Never rejects. */
export interface PolicyScriptSandbox {
  run(source: string, context: PolicyScriptContext): Promise<PolicyScriptRun>;
}

export interface PolicyScriptOptions {
  /** The public keys, by id, that script entries are verified against. */
  keys: PolicyScriptKeySet;
  sandbox: PolicyScriptSandbox;
  /** A monotonic clock in milliseconds; `performance.now` when omitted. */
  now?: () => number;
  /** What this machine has seen of each script; a script it holds paused is not run. */
  health?: ScriptHealth;
  /** The least a finding may be held to on this machine or in this application, if it sets one. */
  floor?: (finding: { ruleId: string; category: string }) => ActionTaken | undefined;
}

/**
 * What the step may wait on a sandbox that has to start its worker first, beyond the script time a
 * capture is allowed. Past the sum, no further script runs for that capture.
 */
export const POLICY_SCRIPT_START_ALLOWANCE_MS = 500;

interface Loaded {
  entry: PolicyScriptEntry;
  attachments: readonly PolicyScriptAttachment[];
  /** Why this entry may not run, when it may not. */
  refusal:
    | Extract<
        PolicyScriptNoVerdictReason,
        'unsigned' | 'bad_signature' | 'unknown_key' | 'revoked_key'
      >
    | undefined;
}

/** What one capture has spent on scripts, and whether the sandbox has given up for it. */
export interface ScriptBudget {
  /** Time the scripts themselves took. */
  spentMs: number;
  /** When the step began, on the options' clock. */
  startedAt: number;
  /** Set once the sandbox could not run a script, so the rest are not tried. */
  unavailable: boolean;
}

/** One script's answer for one finding, before the final action is known. */
export interface ScriptAnswer {
  scriptId: string;
  version: number;
  ruleId: string;
  result: PolicyScriptDecision['result'];
  scriptAction?: ActionTaken;
  /** What the script said to the developer, if it said anything. */
  message?: string;
  /** Whether the entry is enforcing; a shadow entry is only recorded. */
  enforcing: boolean;
  /** What applies when the script gives no answer, from the attachment that matched. */
  fallback: ActionTaken;
  /** Whether the attachment that matched lets the answer be less strict than the fixed action. */
  mayLower: boolean;
  /** Whether the attachment that matched names the rule rather than its category. */
  byRule: boolean;
}

export interface PolicyScripts {
  /** Runs every script attached to the finding's rule or category. */
  answer(
    finding: { ruleId: string; category: string },
    context: PolicyScriptContext,
    budget: ScriptBudget,
  ): Promise<ScriptAnswer[]>;
  /** A fresh budget for one capture. */
  budget(): ScriptBudget;
  /** Keeps what this capture learned of each script's health. Never throws. */
  finish(): void;
  /** Whether any script is attached to the finding's rule or category. */
  appliesTo(finding: { ruleId: string; category: string }): boolean;
}

const attaches = (
  attachment: PolicyScriptAttachment,
  finding: { ruleId: string; category: string },
) =>
  'ruleId' in attachment.target
    ? attachment.target.ruleId === finding.ruleId
    : attachment.target.category === finding.category;

/**
 * The scripts a bundle carries, each checked once against the keys this host holds and the key ids
 * the bundle revokes. An entry that fails the check stays in the set, so the finding it is attached
 * to records why no script decided.
 */
export function loadPolicyScripts(
  bundle: {
    scripts?: readonly unknown[] | undefined;
    revokedKeyIds?: readonly string[] | undefined;
  },
  options: PolicyScriptOptions,
): PolicyScripts {
  const revoked = bundle.revokedKeyIds ?? [];
  const loaded: Loaded[] = [];
  for (const raw of bundle.scripts ?? []) {
    const entry = raw as PolicyScriptEntry;
    const verdict = verifyScriptEntry(raw, options.keys, revoked);
    const attachments = Array.isArray(entry.attachments) ? entry.attachments : [];
    loaded.push({ entry, attachments, refusal: verdict.ok ? undefined : verdict.reason });
  }

  const now = options.now ?? (() => performance.now());
  const stepMs = POLICY_SCRIPT_LIMITS.captureMs + POLICY_SCRIPT_START_ALLOWANCE_MS;

  const applicable = (finding: { ruleId: string; category: string }): Loaded[] =>
    loaded.filter((script) => script.attachments.some((a) => attaches(a, finding)));

  // The attachment that decides a finding's terms: the one naming its rule, else its category.
  const matched = (script: Loaded, finding: { ruleId: string; category: string }) => {
    const hits = script.attachments.filter((a) => attaches(a, finding));
    const byRule = hits.find((a) => 'ruleId' in a.target);
    const attachment = byRule ?? hits[0];
    return attachment === undefined
      ? undefined
      : {
          fallback: attachment.fallback,
          mayLower: attachment.mayLower,
          byRule: byRule !== undefined,
        };
  };

  return {
    appliesTo: (finding) => applicable(finding).length > 0,

    budget: () => ({ spentMs: 0, startedAt: now(), unavailable: false }),

    finish: () => {
      options.health?.save();
    },

    async answer(finding, context, budget) {
      const answers: ScriptAnswer[] = [];
      for (const script of applicable(finding)) {
        const { id, version } = script.entry;
        const terms = matched(script, finding);
        if (terms === undefined) continue;
        const base = {
          scriptId: id,
          version,
          ruleId: finding.ruleId,
          enforcing: script.entry.mode === 'enforcing',
          ...terms,
        };
        if (script.refusal !== undefined) {
          answers.push({ ...base, result: script.refusal });
          continue;
        }
        if (options.health?.isPaused(id, version) === true) {
          answers.push({ ...base, result: 'paused' });
          continue;
        }
        if (budget.unavailable) {
          answers.push({ ...base, result: 'sandbox_unavailable' });
          continue;
        }
        if (
          budget.spentMs >= POLICY_SCRIPT_LIMITS.captureMs ||
          now() - budget.startedAt >= stepMs
        ) {
          answers.push({ ...base, result: 'budget' });
          continue;
        }
        const before = now();
        const run = await options.sandbox.run(script.entry.source, context);
        // A run that failed may report no time at all, so it is charged what the clock saw.
        budget.spentMs += run.ok ? run.durationMs : Math.max(run.durationMs, now() - before);
        if (!run.ok) {
          if (run.reason === 'sandbox_unavailable') budget.unavailable = true;
          else options.health?.record(id, version, 'failed');
          answers.push({ ...base, result: run.reason });
          continue;
        }
        const parsed = PolicyScriptResult.safeParse(run.value);
        if (!parsed.success) {
          options.health?.record(id, version, 'failed');
          answers.push({ ...base, result: 'malformed' });
          continue;
        }
        options.health?.record(id, version, 'answered');
        answers.push({
          ...base,
          result: 'decided',
          scriptAction: parsed.data.action,
          ...(parsed.data.message === undefined ? {} : { message: parsed.data.message }),
        });
      }
      return answers;
    },
  };
}
