import * as z from 'zod';

import { EventKind } from './event.ts';
import { ActionTaken, DetectionCategory, Severity } from './finding.ts';
import { Harness } from './harness-map.ts';
import { POLICY_SCRIPT_LIMITS, PolicyScriptMode } from './policy-script-decision.ts';
import { PolicyTarget } from './policy-target.ts';

/** Where a script decides, and what applies when it cannot. */
export const PolicyScriptAttachment = z
  .object({
    target: PolicyTarget,
    fallback: ActionTaken,
    /** Whether the script may answer with a less strict action than the fixed one. */
    mayLower: z.boolean(),
  })
  .meta({ id: 'PolicyScriptAttachment' });
export type PolicyScriptAttachment = z.infer<typeof PolicyScriptAttachment>;

const Sha256Hex = z.string().regex(/^[0-9a-f]{64}$/, 'a sha-256 hex digest');

/**
 * What the signature covers: the entry without `signature`, as canonical JSON
 * (object keys sorted at every depth, no whitespace).
 */
export const PolicyScriptPayload = z
  .object({
    id: z.string().min(1).max(128),
    version: z.number().int().positive(),
    sourceHash: Sha256Hex,
    attachments: z.array(PolicyScriptAttachment).min(1).max(POLICY_SCRIPT_LIMITS.attachments),
    mode: PolicyScriptMode,
    source: z.string().min(1).max(POLICY_SCRIPT_LIMITS.sourceChars),
    keyId: z.string().min(1).max(128),
  })
  .meta({ id: 'PolicyScriptPayload' });
export type PolicyScriptPayload = z.infer<typeof PolicyScriptPayload>;

/** A script entry as the bundle carries it: the payload and an Ed25519 signature over it, base64. */
export const PolicyScriptEntry = PolicyScriptPayload.extend({
  signature: z.base64(),
}).meta({ id: 'PolicyScriptEntry' });
export type PolicyScriptEntry = z.infer<typeof PolicyScriptEntry>;

/** The public keys a host verifies script entries against, as SPKI PEMs by key id. */
export const PolicyScriptKeySet = z
  .record(z.string().min(1).max(128), z.string().min(1))
  .meta({ id: 'PolicyScriptKeySet' });
export type PolicyScriptKeySet = z.infer<typeof PolicyScriptKeySet>;

const ScriptFinding = z.object({
  ruleId: z.string(),
  category: DetectionCategory,
  severity: Severity,
});

/** What `run(ctx)` receives. Holds no user, device, repository, session or raw text. */
export const PolicyScriptContext = z
  .object({
    finding: ScriptFinding.extend({
      confidence: z.number().min(0).max(1),
      maskedValue: z.string(),
      spanLength: z.number().int().nonnegative(),
      detectionName: z.string(),
    }),
    call: z.object({
      captureKind: EventKind,
      toolName: z.string().nullable(),
      model: z.string().nullable(),
      /** The harness, or the SDK surface, the call came from. */
      harness: Harness,
      /** Whether the field can be rewritten, so a redact can be carried out. */
      rewritable: z.boolean(),
    }),
    /** The other findings in the same capture. */
    findings: z.array(ScriptFinding),
    /** The action the fixed policy would take. */
    fixed: ActionTaken,
  })
  .meta({ id: 'PolicyScriptContext' });
export type PolicyScriptContext = z.infer<typeof PolicyScriptContext>;

/** What `run(ctx)` returns. */
export const PolicyScriptResult = z
  .object({
    action: ActionTaken,
    message: z.string().max(POLICY_SCRIPT_LIMITS.messageChars).optional(),
  })
  .meta({ id: 'PolicyScriptResult' });
export type PolicyScriptResult = z.infer<typeof PolicyScriptResult>;
