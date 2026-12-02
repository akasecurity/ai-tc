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
}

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

/** One script's answer for one finding, before the final action is known. */
export interface ScriptAnswer {
  scriptId: string;
  version: number;
  ruleId: string;
  result: PolicyScriptDecision['result'];
  scriptAction?: ActionTaken;
}

export interface PolicyScripts {
  /** Runs every script attached to the finding's rule or category. */
  answer(
    finding: { ruleId: string; category: string },
    context: PolicyScriptContext,
    budget: { spentMs: number },
  ): Promise<ScriptAnswer[]>;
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

  const applicable = (finding: { ruleId: string; category: string }): Loaded[] =>
    loaded.filter((script) => script.attachments.some((a) => attaches(a, finding)));

  return {
    appliesTo: (finding) => applicable(finding).length > 0,

    async answer(finding, context, budget) {
      const answers: ScriptAnswer[] = [];
      for (const script of applicable(finding)) {
        const { id, version } = script.entry;
        const base = { scriptId: id, version, ruleId: finding.ruleId };
        if (script.refusal !== undefined) {
          answers.push({ ...base, result: script.refusal });
          continue;
        }
        if (budget.spentMs >= POLICY_SCRIPT_LIMITS.captureMs) {
          answers.push({ ...base, result: 'budget' });
          continue;
        }
        const run = await options.sandbox.run(script.entry.source, context);
        budget.spentMs += run.durationMs;
        if (!run.ok) {
          answers.push({ ...base, result: run.reason });
          continue;
        }
        const parsed = PolicyScriptResult.safeParse(run.value);
        answers.push(
          parsed.success
            ? { ...base, result: 'decided', scriptAction: parsed.data.action }
            : { ...base, result: 'malformed' },
        );
      }
      return answers;
    },
  };
}
