import { createHash, generateKeyPairSync, sign } from 'node:crypto';

import { canonicalJson, registerRulePack } from '@akasecurity/plugin-sdk';
import type {
  PolicyBundle,
  PolicyScriptEntry,
  PolicyScriptKeySet,
  PolicyScriptPayload,
} from '@akasecurity/schema';

registerRulePack('policy-script-test-pack', [
  {
    specVersion: 1,
    id: 'ps/secret-marker',
    name: 'Policy-script secret marker',
    category: 'secret',
    severity: 'critical',
    matcher: { type: 'keyword', keywords: ['PS_SECRET_MARKER'] },
    examples: ['PS_SECRET_MARKER'],
  },
  {
    specVersion: 1,
    id: 'ps/pii-marker',
    name: 'Policy-script PII marker',
    category: 'pii',
    severity: 'medium',
    matcher: { type: 'keyword', keywords: ['PS_PII_MARKER'] },
    examples: ['PS_PII_MARKER'],
  },
]);

export const KEY_ID = 'deploy-key-1';
export const signingPair = generateKeyPairSync('ed25519');
export const otherPair = generateKeyPairSync('ed25519');
export const KEYS: PolicyScriptKeySet = {
  [KEY_ID]: signingPair.publicKey.export({ type: 'spki', format: 'pem' }),
};

export const ALLOW = 'function run(ctx) { return { action: "allow" }; }';

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex');

export function signedEntry(
  source: string,
  overrides: Partial<PolicyScriptPayload> = {},
  signWith = signingPair.privateKey,
): PolicyScriptEntry {
  const payload: PolicyScriptPayload = {
    id: 'script-1',
    version: 1,
    sourceHash: sha256(source),
    attachments: [{ target: { ruleId: 'ps/secret-marker' }, fallback: 'block', mayLower: false }],
    mode: 'shadow',
    source,
    keyId: KEY_ID,
    ...overrides,
  };
  const signature = sign(null, Buffer.from(canonicalJson(payload)), signWith).toString('base64');
  return { ...payload, signature };
}

export function bundleWith(
  scripts: readonly unknown[] | undefined,
  extra: Partial<PolicyBundle> = {},
  secretAction: 'block' | 'warn' = 'block',
  piiAction: 'block' | 'warn' | 'log' = 'warn',
): PolicyBundle {
  return {
    version: 'test',
    policies: [
      {
        id: '8f3c1f0e-7a52-4c1c-9a45-5d3d1d9a1b11',
        scope: 'global',
        target: { ruleId: 'ps/secret-marker' },
        action: secretAction,
        enabled: true,
      },
      {
        id: '5b0d9c3e-3c0e-4b52-8d0b-2f7f6a1a9c10',
        scope: 'global',
        target: { ruleId: 'ps/pii-marker' },
        action: piiAction,
        enabled: true,
      },
      {
        id: '0c2f1b6e-5d3a-4f7a-9d21-6f0f3c9b7e55',
        scope: 'global',
        target: { ruleId: 'core-pii/email' },
        action: 'warn',
        enabled: true,
      },
    ],
    rules: [],
    ...(scripts === undefined ? {} : { scripts: scripts as PolicyScriptEntry[] }),
    customKeywords: [],
    fetchedAt: new Date().toISOString(),
    ...extra,
  };
}
