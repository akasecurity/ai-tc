import * as z from 'zod';

import { ActionTaken } from './finding.ts';

export const POLICY_SCRIPT_LIMITS = {
  /** Wall clock for one run, in milliseconds. */
  runMs: 50,
  /** Wall clock for every run in one capture, in milliseconds. */
  captureMs: 200,
  /** Source size, in characters. */
  sourceChars: 65_536,
  /** Longest message a result may carry. */
  messageChars: 500,
  /** Consecutive failures after which a host stops running a script. */
  failuresBeforePause: 10,
  /** Most attachments one script may have. */
  attachments: 200,
  /** Most scripts one bundle may carry. */
  scripts: 100,
  /** Most decision records one capture may carry. */
  decisionsPerCapture: 64,
} as const;

export const PolicyScriptMode = z.enum(['shadow', 'enforcing']).meta({ id: 'PolicyScriptMode' });
export type PolicyScriptMode = z.infer<typeof PolicyScriptMode>;

/** Why a script gave no answer, so its fixed action applied. */
export const PolicyScriptNoVerdictReason = z
  .enum([
    'timeout',
    'memory',
    'error',
    'malformed',
    'budget',
    'sandbox_unavailable',
    'unsigned',
    'bad_signature',
    'unknown_key',
    'revoked_key',
    'paused',
  ])
  .meta({ id: 'PolicyScriptNoVerdictReason' });
export type PolicyScriptNoVerdictReason = z.infer<typeof PolicyScriptNoVerdictReason>;

export const PolicyScriptDecisionResult = z
  .union([z.literal('decided'), PolicyScriptNoVerdictReason])
  .meta({ id: 'PolicyScriptDecisionResult' });
export type PolicyScriptDecisionResult = z.infer<typeof PolicyScriptDecisionResult>;

/** One script's part in one finding's action, as a host records it on the capture. */
export const PolicyScriptDecision = z
  .object({
    scriptId: z.string().min(1).max(128),
    version: z.number().int().positive(),
    ruleId: z.string(),
    mode: PolicyScriptMode,
    result: PolicyScriptDecisionResult,
    /** What the script answered; absent when it gave no answer. In shadow mode, what would have applied. */
    scriptAction: ActionTaken.optional(),
    fixedAction: ActionTaken,
    finalAction: ActionTaken,
    /** Whether the host held the answer back to a stricter action. */
    clamped: z.boolean(),
  })
  .meta({ id: 'PolicyScriptDecision' });
export type PolicyScriptDecision = z.infer<typeof PolicyScriptDecision>;
