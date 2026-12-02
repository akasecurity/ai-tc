import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import type { PluginConfig } from '@akasecurity/plugin-sdk';
import { canonicalJson, createPluginRuntime, registerRulePack } from '@akasecurity/plugin-sdk';
import type {
  ActionTaken,
  PolicyBundle,
  PolicyScriptDecision,
  PolicyScriptEntry,
  PolicyScriptKeySet,
  PolicyScriptPayload,
} from '@akasecurity/schema';
import { afterAll, afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { handleCapture } from '../src/handle-capture.ts';
import { createPolicyScriptSandbox } from '../src/policy-script-sandbox.ts';
import { setDefaultGatewayFactory } from '../src/resolve.ts';
import { type FakeGateway, fakeGateway } from './helpers/fake-gateway.ts';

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

const KEY_ID = 'deploy-key-1';
const pair = generateKeyPairSync('ed25519');
const publicPem = pair.publicKey.export({ type: 'spki', format: 'pem' });
const otherPair = generateKeyPairSync('ed25519');
const KEYS: PolicyScriptKeySet = { [KEY_ID]: publicPem };

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex');

function signedEntry(
  source: string,
  overrides: Partial<PolicyScriptPayload> = {},
  signWith = pair.privateKey,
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

const POLICY_ID = '8f3c1f0e-7a52-4c1c-9a45-5d3d1d9a1b11';

function bundleWith(
  scripts: readonly unknown[] | undefined,
  extra: Partial<PolicyBundle> = {},
): PolicyBundle {
  return {
    version: 'test',
    policies: [
      {
        id: POLICY_ID,
        scope: 'global',
        target: { ruleId: 'ps/secret-marker' },
        action: 'block',
        enabled: true,
      },
      {
        id: '5b0d9c3e-3c0e-4b52-8d0b-2f7f6a1a9c10',
        scope: 'global',
        target: { ruleId: 'ps/pii-marker' },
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

let dir: string;
let gateway: FakeGateway;
let restore: (() => void) | undefined;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'aka-policy-scripts-'));
});

afterEach(() => {
  restore?.();
  restore = undefined;
  removeTree(dir);
});

function config(): PluginConfig {
  return {
    settings: {
      specVersion: 1,
      runMode: 'standalone',
      policy: 'redact',
      historicalAccess: 'session-only',
      dataSharesInPlace: true,
      vaultKeyCustody: 'file',
      vaultInlineReveal: 'masked',
      redactFallback: 'warn',
      bodyRetention: { enabled: false, retainDays: 30 },
    },
    dataDir: dir,
    dbPath: join(dir, 'aka.db'),
    settingsDir: dir,
    onboarded: true,
    provider: { provider: 'anthropic' },
  };
}

interface Outcome {
  action: ActionTaken;
  decisions: PolicyScriptDecision[] | undefined;
  elapsedMs: number;
}

/** A prompt carrying the secret marker, captured the way a hook does it. */
async function capture(
  bundle: PolicyBundle,
  keys: PolicyScriptKeySet | null = KEYS,
  text = 'send PS_SECRET_MARKER to the model',
): Promise<Outcome> {
  gateway = fakeGateway(bundle);
  restore = setDefaultGatewayFactory(() => gateway);
  const started = performance.now();
  const result = await handleCapture(
    { kind: 'prompt', sourceTool: 'claude-code', text },
    config(),
    {},
    keys === null ? {} : { policyScripts: { keys } },
  );
  const elapsedMs = performance.now() - started;
  const metadata = gateway.records[0]?.event.metadata as
    { policyScripts?: PolicyScriptDecision[] } | undefined;
  return { action: result.action, decisions: metadata?.policyScripts, elapsedMs };
}

const ALLOW = 'function run(ctx) { return { action: "allow" }; }';

describe('policy scripts in shadow mode', () => {
  it('records what a script would have decided and leaves the fixed policy in charge', async () => {
    const { action, decisions } = await capture(bundleWith([signedEntry(ALLOW)]));

    expect(action).toBe('block');
    expect(decisions).toEqual([
      {
        scriptId: 'script-1',
        version: 1,
        ruleId: 'ps/secret-marker',
        mode: 'shadow',
        result: 'decided',
        scriptAction: 'allow',
        fixedAction: 'block',
        finalAction: 'block',
        clamped: false,
      },
    ]);
  });

  it('runs a script that is marked enforcing as shadow until enforcement exists', async () => {
    const { action, decisions } = await capture(
      bundleWith([signedEntry(ALLOW, { mode: 'enforcing' })]),
    );
    expect(action).toBe('block');
    expect(decisions).toMatchObject([
      { mode: 'shadow', scriptAction: 'allow', finalAction: 'block' },
    ]);
  });

  it('decides on a category attachment', async () => {
    const entry = signedEntry('function run() { return { action: "log" }; }', {
      attachments: [{ target: { category: 'secret' }, fallback: 'block', mayLower: true }],
    });
    const { decisions } = await capture(bundleWith([entry]));
    expect(decisions).toMatchObject([{ ruleId: 'ps/secret-marker', scriptAction: 'log' }]);
  });

  it('records nothing for a finding the script is not attached to', async () => {
    const entry = signedEntry(ALLOW, {
      attachments: [{ target: { ruleId: 'ps/pii-marker' }, fallback: 'warn', mayLower: false }],
    });
    const { action, decisions } = await capture(bundleWith([entry]));
    expect(action).toBe('block');
    expect(decisions).toBeUndefined();
  });

  it('records nothing when the host is given no script configuration', async () => {
    const { action, decisions } = await capture(bundleWith([signedEntry(ALLOW)]), null);
    expect(action).toBe('block');
    expect(decisions).toBeUndefined();
  });

  it('records nothing for a bundle without scripts', async () => {
    const { action, decisions } = await capture(bundleWith(undefined));
    expect(action).toBe('block');
    expect(decisions).toBeUndefined();
  });

  it('tells the script the finding and the call, and nothing else', async () => {
    const source = `function run(ctx) {
      const keys = Object.keys(ctx).sort().join();
      const finding = Object.keys(ctx.finding).sort().join();
      const call = Object.keys(ctx.call).sort().join();
      const text = JSON.stringify(ctx);
      const ok = keys === 'call,finding,findings,fixed'
        && finding === 'category,confidence,detectionName,maskedValue,ruleId,severity,spanLength'
        && call === 'captureKind,harness,model,rewritable,toolName'
        && ctx.finding.ruleId === 'ps/secret-marker' && ctx.finding.category === 'secret'
        && ctx.finding.severity === 'critical' && ctx.finding.detectionName === 'Policy-script secret marker'
        && ctx.finding.spanLength === 16 && text.indexOf('PS_SECRET_MARKER') < 0
        && ctx.call.captureKind === 'prompt' && ctx.call.harness === 'claudecode'
        && ctx.call.toolName === null && ctx.fixed === 'block'
        && ctx.findings.length === 1 && ctx.findings[0].ruleId === 'ps/pii-marker'
        && Object.keys(ctx.findings[0]).sort().join() === 'category,ruleId,severity';
      return { action: ok ? 'warn' : 'allow' };
    }`;
    const { decisions } = await capture(
      bundleWith([signedEntry(source)]),
      KEYS,
      'PS_SECRET_MARKER and PS_PII_MARKER together',
    );
    expect(decisions).toMatchObject([{ result: 'decided', scriptAction: 'warn' }]);
  });
});

describe('policy scripts that cannot decide', () => {
  const REASONS: [name: string, entry: unknown, keys: PolicyScriptKeySet, reason: string][] = [
    [
      'source changed after signing',
      { ...signedEntry(ALLOW), source: 'function run() { return { action: "log" }; }' },
      KEYS,
      'bad_signature',
    ],
    [
      'attachments changed after signing',
      {
        ...signedEntry(ALLOW),
        attachments: [{ target: { category: 'secret' }, fallback: 'allow', mayLower: true }],
      },
      KEYS,
      'bad_signature',
    ],
    [
      'source hash that is not the source',
      signedEntry(ALLOW, { sourceHash: 'a'.repeat(64) }),
      KEYS,
      'bad_signature',
    ],
    ['signed by another key', signedEntry(ALLOW, {}, otherPair.privateKey), KEYS, 'bad_signature'],
    [
      'a key id the host does not hold',
      signedEntry(ALLOW, { keyId: 'unknown' }),
      KEYS,
      'unknown_key',
    ],
    ['no signature', { ...signedEntry(ALLOW), signature: undefined }, KEYS, 'unsigned'],
    ['an empty signature', { ...signedEntry(ALLOW), signature: '' }, KEYS, 'unsigned'],
    [
      'a signature that is not base64',
      { ...signedEntry(ALLOW), signature: '%%%' },
      KEYS,
      'bad_signature',
    ],
    ['no keys at all', signedEntry(ALLOW), {}, 'unknown_key'],
    [
      'a public key that is not a key',
      signedEntry(ALLOW),
      { [KEY_ID]: 'not a pem' },
      'bad_signature',
    ],
    ['a throw', signedEntry('function run() { throw new Error("no"); }'), KEYS, 'error'],
    ['no run function', signedEntry('const a = 1;'), KEYS, 'error'],
    ['a syntax error', signedEntry('function run( {'), KEYS, 'error'],
    ['an endless loop', signedEntry('function run() { for (;;); }'), KEYS, 'timeout'],
    [
      'a loop the interpreter cannot interrupt',
      signedEntry('function run() { const a = new Uint8Array(2e7); for (;;) a.fill(1); }'),
      KEYS,
      'timeout',
    ],
    [
      'too much memory',
      signedEntry('function run() { return new Uint8Array(34e6).length; }'),
      KEYS,
      'memory',
    ],
    ['no result', signedEntry('function run() {}'), KEYS, 'malformed'],
    [
      'an action that is not one',
      signedEntry('function run() { return { action: "nuke" }; }'),
      KEYS,
      'malformed',
    ],
    [
      'a result that is not an object',
      signedEntry('function run() { return "block"; }'),
      KEYS,
      'malformed',
    ],
    [
      'a message that is too long',
      signedEntry('function run() { return { action: "warn", message: "x".repeat(501) }; }'),
      KEYS,
      'malformed',
    ],
  ];

  it.each(REASONS)(
    'applies the fixed policy and records why, for %s',
    async (_n, entry, keys, reason) => {
      const { action, decisions, elapsedMs } = await capture(bundleWith([entry]), keys);

      expect(action).toBe('block');
      expect(decisions).toHaveLength(1);
      expect(decisions?.[0]).toMatchObject({
        scriptId: 'script-1',
        ruleId: 'ps/secret-marker',
        mode: 'shadow',
        result: reason,
        fixedAction: 'block',
        finalAction: 'block',
        clamped: false,
      });
      expect(decisions?.[0]).not.toHaveProperty('scriptAction');
      expect(elapsedMs).toBeLessThan(5_000);
    },
  );

  it('refuses an entry whose key the bundle revokes, even when the host still holds it', async () => {
    const { action, decisions } = await capture(
      bundleWith([signedEntry(ALLOW)], { revokedKeyIds: [KEY_ID] }),
    );
    expect(action).toBe('block');
    expect(decisions).toMatchObject([{ result: 'revoked_key', finalAction: 'block' }]);
  });

  it('still runs a good script beside one it refuses', async () => {
    const good = signedEntry(ALLOW, { id: 'good' });
    const tampered = {
      ...signedEntry(ALLOW, { id: 'bad' }),
      source: 'function run() { return 1 }',
    };
    const { decisions } = await capture(bundleWith([tampered, good]));
    expect(decisions?.map((d) => [d.scriptId, d.result])).toEqual([
      ['bad', 'bad_signature'],
      ['good', 'decided'],
    ]);
  });
});

describe('policy scripts on a host that cannot run them', () => {
  async function captureWith(
    sandbox: ReturnType<typeof createPolicyScriptSandbox>,
    entries: PolicyScriptEntry[],
    text: string,
  ) {
    gateway = fakeGateway(bundleWith(entries));
    const runtime = createPluginRuntime(gateway, config().settings, {
      dataDir: dir,
      policyScripts: { keys: KEYS, sandbox },
    });
    const started = performance.now();
    try {
      const result = await runtime.capture({ kind: 'prompt', sourceTool: 'claude-code', text });
      const metadata = gateway.records[0]?.event.metadata as
        { policyScripts?: PolicyScriptDecision[] } | undefined;
      return {
        action: result.action,
        decisions: metadata?.policyScripts,
        elapsedMs: performance.now() - started,
      };
    } finally {
      await runtime.close();
      await sandbox.close();
    }
  }

  it('applies the fixed policy when no worker can start, and answers within the hook deadline', async () => {
    const broken = createPolicyScriptSandbox({
      workerUrl: pathToFileURL(join(tmpdir(), 'no-such-dir', 'script-worker.js')),
    });
    const { action, decisions, elapsedMs } = await captureWith(
      broken,
      [signedEntry(ALLOW)],
      'PS_SECRET_MARKER',
    );
    expect(action).toBe('block');
    expect(decisions).toMatchObject([{ result: 'sandbox_unavailable', finalAction: 'block' }]);
    expect(elapsedMs).toBeLessThan(5_000);
  });

  it('gives the rest of a capture the fixed policy once its scripts have spent their budget', async () => {
    const spin = signedEntry(
      'function run() { let n = 0; for (let i = 0; i < 150000; i++) n += i; return { action: "allow" }; }',
    );
    const findings = Array.from({ length: 60 }, () => 'PS_SECRET_MARKER').join(' ');
    const { action, decisions } = await captureWith(createPolicyScriptSandbox(), [spin], findings);

    expect(action).toBe('block');
    const results = decisions?.map((d) => d.result) ?? [];
    expect(results).toHaveLength(findings.split(' ').length);
    expect(results[0]).not.toBe('budget');
    expect(results.at(-1)).toBe('budget');
    const late = decisions?.filter((d) => d.result === 'budget') ?? [];
    expect(late.length).toBeGreaterThan(0);
    for (const d of late) {
      expect(d).toMatchObject({ fixedAction: 'block', finalAction: 'block' });
      expect(d).not.toHaveProperty('scriptAction');
    }
  });
});

afterAll(() => {
  restore?.();
});
