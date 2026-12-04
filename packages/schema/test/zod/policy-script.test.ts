import { describe, expect, it } from 'vitest';

import { EventMetadata } from '../../src/zod/event.ts';
import { POLICY_BUNDLE_SHAPE_ID, PolicyBundle } from '../../src/zod/policy.ts';
import {
  PolicyScriptContext,
  PolicyScriptEntry,
  PolicyScriptKeySet,
  PolicyScriptResult,
} from '../../src/zod/policy-script.ts';
import {
  POLICY_SCRIPT_LIMITS,
  PolicyScriptDecision,
  PolicyScriptNoVerdictReason,
} from '../../src/zod/policy-script-decision.ts';

const policyId = '8f3c1f0e-7a52-4c1c-9a45-5d3d1d9a1b11';

const entry = {
  id: 'pol-script-1',
  version: 3,
  sourceHash: 'a'.repeat(64),
  attachments: [
    { target: { ruleId: 'secrets/aws-access-key' }, fallback: 'block', mayLower: false },
    { target: { category: 'pii' }, fallback: 'warn', mayLower: true },
  ],
  mode: 'shadow',
  source: 'function run(ctx) { return { action: "warn" }; }',
  keyId: 'deploy-key-1',
  signature: 'c2lnbmF0dXJl',
};

const bundle = {
  version: 'v1',
  policies: [
    {
      id: policyId,
      scope: 'global',
      target: { category: 'secret' },
      action: 'block',
      enabled: true,
    },
  ],
  customKeywords: [],
  fetchedAt: '2026-10-28T10:00:00.000Z',
};

describe('the scripts section of the policy bundle', () => {
  it('is optional: a bundle without it parses with no scripts', () => {
    const parsed = PolicyBundle.parse(bundle);
    expect(parsed.scripts).toBeUndefined();
    expect(parsed.revokedKeyIds).toBeUndefined();
  });

  it('carries signed entries and revoked key ids through the parse', () => {
    const parsed = PolicyBundle.parse({ ...bundle, scripts: [entry], revokedKeyIds: ['old-key'] });
    expect(parsed.scripts).toEqual([entry]);
    expect(parsed.revokedKeyIds).toEqual(['old-key']);
  });

  it('is dropped by a reader that predates it, which keeps every fixed policy', () => {
    const olderReader = PolicyBundle.omit({ scripts: true, revokedKeyIds: true });
    const parsed = olderReader.parse({ ...bundle, scripts: [entry], revokedKeyIds: ['old-key'] });
    expect(parsed).not.toHaveProperty('scripts');
    expect(parsed).not.toHaveProperty('revokedKeyIds');
    expect(parsed.policies).toEqual(bundle.policies);
  });

  it('carries the categories a script may not lower, and an older reader drops them', () => {
    const parsed = PolicyBundle.parse({ ...bundle, lockedCategories: ['pii', 'phi'] });
    expect(parsed.lockedCategories).toEqual(['pii', 'phi']);
    expect(PolicyBundle.parse(bundle).lockedCategories).toBeUndefined();
    expect(PolicyBundle.safeParse({ ...bundle, lockedCategories: ['nonsense'] }).success).toBe(
      false,
    );
    const older = PolicyBundle.omit({ lockedCategories: true });
    expect(older.parse({ ...bundle, lockedCategories: ['pii'] })).not.toHaveProperty(
      'lockedCategories',
    );
  });

  it('changes the bundle shape id, field by field', () => {
    const named = new Set(POLICY_BUNDLE_SHAPE_ID.split(','));
    for (const key of [
      'scripts',
      'revokedKeyIds',
      'lockedCategories',
      ...Object.keys(PolicyScriptEntry.shape).map((k) => `scripts.${k}`),
      'scripts.attachments.fallback',
      'scripts.attachments.mayLower',
      'scripts.attachments.target',
    ]) {
      expect(named, key).toContain(key);
    }
  });
});

describe('PolicyScriptEntry', () => {
  it('refuses an unsigned entry', () => {
    const unsigned: Partial<typeof entry> = { ...entry };
    delete unsigned.signature;
    expect(PolicyScriptEntry.safeParse(unsigned).success).toBe(false);
  });

  it('refuses a mode outside shadow and enforcing', () => {
    expect(PolicyScriptEntry.safeParse({ ...entry, mode: 'off' }).success).toBe(false);
  });

  it('refuses a source over the size limit', () => {
    const source = 'x'.repeat(POLICY_SCRIPT_LIMITS.sourceChars + 1);
    expect(PolicyScriptEntry.safeParse({ ...entry, source }).success).toBe(false);
  });

  it('refuses a source hash that is not a sha-256 hex digest', () => {
    expect(PolicyScriptEntry.safeParse({ ...entry, sourceHash: 'nope' }).success).toBe(false);
  });

  it('refuses an attachment with no fallback action', () => {
    const attachments = [{ target: { category: 'pii' }, mayLower: false }];
    expect(PolicyScriptEntry.safeParse({ ...entry, attachments }).success).toBe(false);
  });

  it('refuses an entry with no attachment', () => {
    expect(PolicyScriptEntry.safeParse({ ...entry, attachments: [] }).success).toBe(false);
  });
});

describe('PolicyScriptKeySet', () => {
  it('maps a key id to its public key', () => {
    const keys = { 'deploy-key-1': '-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----\n' };
    expect(PolicyScriptKeySet.parse(keys)).toEqual(keys);
  });

  it('refuses an empty public key', () => {
    expect(PolicyScriptKeySet.safeParse({ k: '' }).success).toBe(false);
  });
});

describe('the run contract', () => {
  const ctx = {
    finding: {
      ruleId: 'secrets/aws-access-key',
      category: 'secret',
      severity: 'critical',
      confidence: 0.92,
      maskedValue: 'AKIA************',
      spanLength: 20,
      detectionName: 'AWS access key',
    },
    call: {
      captureKind: 'prompt',
      toolName: null,
      model: 'claude-opus-4-1',
      harness: 'claudecode',
      rewritable: true,
    },
    findings: [{ ruleId: 'pii/email', category: 'pii', severity: 'low' }],
    fixed: 'block',
  };

  it('accepts the context a host builds', () => {
    expect(PolicyScriptContext.parse(ctx)).toEqual(ctx);
  });

  it('carries no user, device, repository, session or raw text', () => {
    const keys = JSON.stringify(Object.keys(PolicyScriptContext.shape));
    expect(keys).toBe(JSON.stringify(['finding', 'call', 'findings', 'fixed']));
    const callKeys = Object.keys(PolicyScriptContext.shape.call.shape).sort();
    expect(callKeys).toEqual(['captureKind', 'harness', 'model', 'rewritable', 'toolName']);
    const findingKeys = Object.keys(PolicyScriptContext.shape.finding.shape).sort();
    expect(findingKeys).toEqual([
      'category',
      'confidence',
      'detectionName',
      'maskedValue',
      'ruleId',
      'severity',
      'spanLength',
    ]);
  });

  it('accepts every action, with or without a message', () => {
    for (const action of ['allow', 'log', 'warn', 'redact', 'block']) {
      expect(PolicyScriptResult.safeParse({ action }).success).toBe(true);
    }
    expect(PolicyScriptResult.parse({ action: 'warn', message: 'why' }).message).toBe('why');
  });

  it('refuses an action outside the five, and a message over the cap', () => {
    expect(PolicyScriptResult.safeParse({ action: 'quarantine' }).success).toBe(false);
    expect(PolicyScriptResult.safeParse({ action: 'warn', message: 7 }).success).toBe(false);
    const message = 'm'.repeat(POLICY_SCRIPT_LIMITS.messageChars + 1);
    expect(PolicyScriptResult.safeParse({ action: 'warn', message }).success).toBe(false);
  });
});

describe('PolicyScriptDecision', () => {
  const decided = {
    scriptId: 'pol-script-1',
    version: 3,
    ruleId: 'secrets/aws-access-key',
    mode: 'enforcing',
    result: 'decided',
    scriptAction: 'allow',
    fixedAction: 'block',
    finalAction: 'warn',
    clamped: true,
  };

  it('records a clamped decision', () => {
    expect(PolicyScriptDecision.parse(decided)).toEqual(decided);
  });

  it('records each no-verdict reason from a closed list', () => {
    for (const result of PolicyScriptNoVerdictReason.options) {
      const record = { ...decided, result, scriptAction: undefined, finalAction: 'block' };
      expect(PolicyScriptDecision.safeParse(record).success, result).toBe(true);
    }
    expect(PolicyScriptDecision.safeParse({ ...decided, result: 'allowed' }).success).toBe(false);
  });

  it('rides on a capture beside the metadata it already has, and an older reader drops it', () => {
    const metadata = { toolName: 'Bash', policyScripts: [decided] };
    expect(EventMetadata.parse(metadata).policyScripts).toEqual([decided]);
    const older = EventMetadata.omit({ policyScripts: true });
    expect(older.parse(metadata)).toEqual({ toolName: 'Bash' });
  });

  it('carries how many records a capture left out, as a whole number above zero', () => {
    const parsed = EventMetadata.parse({ policyScripts: [decided], policyScriptsDropped: 6 });
    expect(parsed.policyScriptsDropped).toBe(6);
    for (const bad of [0, -1, 1.5, '6']) {
      expect(EventMetadata.safeParse({ policyScriptsDropped: bad }).success, String(bad)).toBe(
        false,
      );
    }
  });
});
