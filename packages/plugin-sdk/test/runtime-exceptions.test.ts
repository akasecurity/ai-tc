import { randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { BlockedDetectionInput } from '@akasecurity/persistence';
import { createKeyProvider, openLocalDatabase, SecretVault } from '@akasecurity/persistence';
import type {
  EventMetadata,
  ExceptionBundleEntry,
  PolicyBundle,
  WorkspaceSettings,
} from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import type { AtRestVault } from '../src/at-rest-vault.ts';
import type { CaptureRecord, DataGateway } from '../src/data-gateway.ts';
import {
  fingerprintValue,
  grantFingerprint,
  loadOrCreateFingerprintKey,
} from '../src/fingerprint.ts';
import { registerRulePack } from '../src/rule-packs.ts';
import { createPluginRuntime } from '../src/runtime.ts';

// The cold-start floor no longer resolves a bare category to block/redact, so
// tests that need to exercise exception-consumption or the blocked-detections
// ledger inject an explicit enforcing Policy per test, targeting these markers'
// ruleIds. Unique to this file so they never collide with other suites' packs
// or with the real bundled rules.
registerRulePack('exception-test-pack', [
  {
    specVersion: 1,
    id: 'ex/secret-marker',
    name: 'Exception-test secret marker',
    category: 'secret',
    severity: 'critical',
    matcher: { type: 'keyword', keywords: ['EX_SECRET_MARKER'] },
    examples: ['EX_SECRET_MARKER'],
  },
  {
    specVersion: 1,
    id: 'ex/pii-marker',
    name: 'Exception-test PII marker',
    category: 'pii',
    severity: 'medium',
    matcher: { type: 'keyword', keywords: ['EX_PII_MARKER'] },
    examples: ['EX_PII_MARKER'],
  },
]);

function settings(policy: 'redact' | 'warn' = 'redact'): WorkspaceSettings {
  return {
    specVersion: 1,
    runMode: 'standalone',
    policy,
    historicalAccess: 'full',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
  };
}

function bundle(exceptions?: ExceptionBundleEntry[]): PolicyBundle {
  return {
    version: 'test',
    policies: [],
    rules: [],
    ...(exceptions ? { exceptions } : {}),
    customKeywords: [],
    fetchedAt: new Date().toISOString(),
  };
}

function entry(overrides: Partial<ExceptionBundleEntry> & { valueFingerprint: string }) {
  return {
    id: randomUUID(),
    ruleId: 'ex/secret-marker',
    keyVersion: 1,
    capability: 'suppress' as const,
    expiresAt: null,
    maxUses: null,
    useCount: 0,
    conditions: null,
    ...overrides,
  } satisfies ExceptionBundleEntry;
}

interface FakeGateway extends DataGateway {
  records: CaptureRecord[];
  consumed: string[];
  blocked: BlockedDetectionInput[];
}

function fakeGateway(
  b: PolicyBundle,
  opts?: {
    consume?: (id: string) => Promise<boolean>;
    recordBlocked?: (entry: BlockedDetectionInput) => Promise<void>;
  },
): FakeGateway {
  const records: CaptureRecord[] = [];
  const consumed: string[] = [];
  const blocked: BlockedDetectionInput[] = [];
  return {
    records,
    consumed,
    blocked,
    recordCapture: (record) => {
      records.push(record);
      return Promise.resolve();
    },
    ensureInventory: () => Promise.resolve({}),
    recordAuditEvent: () => Promise.resolve(),
    recordLlmCall: () => Promise.resolve(),
    recordLlmCalls: () => Promise.resolve(),
    recordToolCalls: () => Promise.resolve(),
    recordConfigScan: () => Promise.resolve(),
    configInventoryReport: () =>
      Promise.resolve({
        scannedAt: null,
        skills: [],
        hooks: [],
        mcpServers: [],
        configFiles: [],
        topics: [],
      }),
    readSessionProvider: () => Promise.resolve(undefined),
    facets: () => Promise.resolve({ hosts: [], harnesses: [], osVersions: [], projects: [] }),
    getPolicyBundle: () => Promise.resolve(b),
    consumeException: (id) => {
      consumed.push(id);
      return opts?.consume ? opts.consume(id) : Promise.resolve(true);
    },
    recordBlockedDetection: (e) => {
      if (opts?.recordBlocked) return opts.recordBlocked(e);
      blocked.push(e);
      return Promise.resolve();
    },
    recentFindings: () => Promise.resolve([]),
    healthSummary: () =>
      Promise.resolve({
        findings: 0,
        byAction: {} as never,
        bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
        coverage: 0,
      }),
    activityByDay: () => Promise.resolve([]),
    tokenReports: () => Promise.resolve([]),
    knownContentHashes: () => Promise.resolve(new Set<string>()),
    scanLedger: () => Promise.resolve(new Map()),
    scanLedgerPaths: () => Promise.resolve([]),
    recordScanned: () => Promise.resolve(),
    getRuleProbeVerdict: () => Promise.resolve(undefined),
    setRuleProbeVerdict: () => Promise.resolve(),
    openAtRestKeysForPath: () => Promise.resolve([]),
    resolvedAtRestKeysForPath: () => Promise.resolve([]),
    insertResolution: () => Promise.resolve(),
    recordProjectEgress: () =>
      Promise.resolve({
        destinations: 0,
        endpoints: 0,
        callSites: 0,
        truncated: false,
        droppedFiles: [],
      }),
    close: () => Promise.resolve(),
  };
}

function exceptionIdsOf(record: CaptureRecord | undefined): string[] | undefined {
  return (record?.event.metadata as (EventMetadata & { exceptionIds?: string[] }) | undefined)
    ?.exceptionIds;
}

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'aka-runtime-ex-'));
});

afterEach(() => {
  removeTree(dir);
});

describe('exception evaluation — downgrade to allow', () => {
  it('downgrades a matched block to allow, stamps metadata.exceptionIds, records an excepted hit and no finding', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const ex = entry({ valueFingerprint: fingerprintValue(key, 'EX_SECRET_MARKER') });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const text = 'deploy with EX_SECRET_MARKER now';
    const result = await rt.capture({ kind: 'prompt', sourceTool: 'claude-code', text });
    await rt.close();

    // No remaining enforced findings → the benign default decision.
    expect(result.action).toBe('log');
    expect(result.text).toBe(text);
    expect(gw.consumed).toEqual([ex.id]);
    // The detection is recorded under its grant, not as a finding, and the
    // event carries the grant id.
    expect(gw.records).toHaveLength(1);
    expect(gw.records[0]?.findings).toEqual([]);
    expect(gw.records[0]?.excepted).toEqual([
      expect.objectContaining({
        exceptionId: ex.id,
        eventId: gw.records[0]?.event.id,
        ruleId: 'ex/secret-marker',
        span: { start: 12, end: 28 },
      }),
    ]);
    expect(gw.records[0]?.excepted?.[0]?.maskedMatch).not.toContain('EX_SECRET_MARKER');
    expect(result.exceptedFindings?.map((f) => f.ruleId)).toEqual(['ex/secret-marker']);
    expect(exceptionIdsOf(gw.records[0])).toEqual([ex.id]);
    // The grant is the user's own decision about THIS value, and it resolved
    // the finding to 'allow' — so the value crossed, and the stored record
    // shows it crossing. Masking it here would hide from the person who
    // approved it the very thing they approved.
    expect(gw.records[0]?.event.content).toBe(text);
    // Nothing was blocked → no ledger rows.
    expect(gw.blocked).toHaveLength(0);
    expect(result.blockedReferences).toBeUndefined();
  });

  it('does NOT consume an active grant when the detection is Monitor (log-only)', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const ex = entry({ valueFingerprint: fingerprintValue(key, 'EX_SECRET_MARKER') });
    const b = bundle([ex]);
    // The secret detection is set to Monitor: its findings resolve to 'log', never
    // block/redact, so there is no enforcement for the grant to bypass — and its
    // use budget must be preserved (nothing to consume).
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'log',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const result = await rt.processText('deploy with EX_SECRET_MARKER now');
    await rt.close();

    expect(result.action).toBe('log');
    expect(gw.consumed).toEqual([]);
  });

  it('mixed capture: the excepted value passes while an unexcepted finding still enforces', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const ex = entry({ valueFingerprint: fingerprintValue(key, 'EX_SECRET_MARKER') });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/pii-marker' },
        action: 'redact',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const result = await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'send EX_SECRET_MARKER and EX_PII_MARKER',
    });
    await rt.close();

    // The PII finding still redacts; the excepted secret passes through intact.
    expect(result.action).toBe('redact');
    expect(result.text).toContain('EX_SECRET_MARKER');
    expect(result.text).not.toContain('EX_PII_MARKER');
    // Only the enforced detection is a finding; the excepted one is kept apart.
    expect(gw.records[0]?.findings.map((f) => [f.ruleId, f.actionTaken])).toEqual([
      ['ex/pii-marker', 'redact'],
    ]);
    expect(gw.records[0]?.excepted?.map((hit) => [hit.ruleId, hit.exceptionId])).toEqual([
      ['ex/secret-marker', ex.id],
    ]);
    // The still-enforced pair lands in the blocked-detections ledger.
    expect(gw.blocked).toHaveLength(1);
    expect(gw.blocked[0]?.ruleId).toBe('ex/pii-marker');
    expect(result.blockedReferences).toEqual([
      {
        reference: gw.blocked[0]?.reference,
        ruleId: gw.blocked[0]?.ruleId,
        maskedValue: gw.blocked[0]?.maskedValue,
      },
    ]);
  });

  it('consumes once per unique (rule, value) pair and downgrades every span', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const ex = entry({ valueFingerprint: fingerprintValue(key, 'EX_SECRET_MARKER') });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const result = await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'EX_SECRET_MARKER twice: EX_SECRET_MARKER',
    });
    await rt.close();

    expect(gw.consumed).toHaveLength(1);
    expect(result.action).toBe('log');
    expect(result.findings).toHaveLength(2);
    expect(gw.records[0]?.findings.every((f) => f.actionTaken === 'allow')).toBe(true);
  });
});

describe('exception evaluation — fail secure', () => {
  it('still blocks when consume returns false', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const ex = entry({ valueFingerprint: fingerprintValue(key, 'EX_SECRET_MARKER') });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b, { consume: () => Promise.resolve(false) });
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const result = await rt.processText('EX_SECRET_MARKER');
    await rt.close();
    expect(result.action).toBe('block');
    expect(result.text).toBeNull();
  });

  it('still blocks when consume throws', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const ex = entry({ valueFingerprint: fingerprintValue(key, 'EX_SECRET_MARKER') });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b, { consume: () => Promise.reject(new Error('locked')) });
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const result = await rt.processText('EX_SECRET_MARKER');
    await rt.close();
    expect(result.action).toBe('block');
  });

  it('never matches an entry written under a different key version', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const ex = entry({
      valueFingerprint: fingerprintValue(key, 'EX_SECRET_MARKER'),
      keyVersion: key.version + 1,
    });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    expect((await rt.processText('EX_SECRET_MARKER')).action).toBe('block');
    expect(gw.consumed).toHaveLength(0);
    await rt.close();
  });

  it('never matches an expired entry or an exhausted use budget', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const fp = fingerprintValue(key, 'EX_SECRET_MARKER');
    const secretBlockPolicy = {
      id: randomUUID(),
      scope: 'global' as const,
      target: { ruleId: 'ex/secret-marker' },
      action: 'block' as const,
      enabled: true,
    };
    const expired = entry({
      valueFingerprint: fp,
      expiresAt: new Date(Date.now() - 1000).toISOString(),
    });
    const bExpired = bundle([expired]);
    bExpired.policies = [secretBlockPolicy];
    const gwExpired = fakeGateway(bExpired);
    const rtExpired = createPluginRuntime(gwExpired, settings(), { dataDir: dir });
    expect((await rtExpired.processText('EX_SECRET_MARKER')).action).toBe('block');
    expect(gwExpired.consumed).toHaveLength(0);
    await rtExpired.close();

    const exhausted = entry({ valueFingerprint: fp, maxUses: 1, useCount: 1 });
    const bExhausted = bundle([exhausted]);
    bExhausted.policies = [secretBlockPolicy];
    const gwExhausted = fakeGateway(bExhausted);
    const rtExhausted = createPluginRuntime(gwExhausted, settings(), { dataDir: dir });
    expect((await rtExhausted.processText('EX_SECRET_MARKER')).action).toBe('block');
    expect(gwExhausted.consumed).toHaveLength(0);
    await rtExhausted.close();
  });

  it('skips evaluation entirely without a dataDir', async () => {
    const ex = entry({ valueFingerprint: 'irrelevant' });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings());
    expect((await rt.processText('EX_SECRET_MARKER')).action).toBe('block');
    expect(gw.consumed).toHaveLength(0);
    await rt.close();
  });
});

describe('exception evaluation — conditions', () => {
  it('applies when conditions.repo is the capture’s repository identity', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const ex = entry({
      valueFingerprint: fingerprintValue(key, 'EX_SECRET_MARKER'),
      conditions: { repo: 'github.com/acme/payments' },
    });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const result = await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'EX_SECRET_MARKER',
      scopeKey: 'github.com/acme/payments',
      metadata: { repo: 'payments' },
    });
    await rt.close();
    expect(result.action).toBe('log');
    expect(gw.consumed).toEqual([ex.id]);
  });

  it('applies in the repository of a capture keyed by its account', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const ex = entry({
      valueFingerprint: fingerprintValue(key, 'EX_SECRET_MARKER'),
      conditions: { repo: 'github.com/acme/payments' },
    });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const result = await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'EX_SECRET_MARKER',
      scopeKey: 'agent:work:acme',
      repoKey: 'github.com/acme/payments',
      metadata: { repo: 'payments' },
    });
    await rt.close();
    expect(result.action).toBe('log');
    expect(gw.consumed).toEqual([ex.id]);
  });

  it('never matches another repository of the same name, or when the condition has no capture fact', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const ex = entry({
      valueFingerprint: fingerprintValue(key, 'EX_SECRET_MARKER'),
      conditions: { repo: 'github.com/acme/payments' },
    });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const mismatch = await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'EX_SECRET_MARKER',
      scopeKey: 'github.com/other/payments',
      metadata: { repo: 'payments' },
    });
    expect(mismatch.action).toBe('block');

    // The same name with no identity: a checkout with no remote, or any folder
    // called by it.
    const nameOnly = await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'EX_SECRET_MARKER',
      metadata: { repo: 'github.com/acme/payments' },
    });
    expect(nameOnly.action).toBe('block');

    // Condition present but no metadata at all (e.g. the processText path):
    // an absent fact never satisfies a narrowing — NO match.
    const noFact = await rt.processText('EX_SECRET_MARKER');
    expect(noFact.action).toBe('block');
    expect(gw.consumed).toHaveLength(0);
    await rt.close();
  });
});

describe('no exceptions in the bundle — behavior unchanged, zero footprint', () => {
  it('a benign capture creates no key file — zero footprint until enforcement fires', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    expect((await rt.processText('nothing to see here')).action).toBe('log');
    await rt.close();

    // Nothing was enforced and no grants rode the bundle: no fingerprint work,
    // no ledger rows, and — decisive for upgrade footprint — no key file.
    expect(existsSync(join(dir, 'exception.key'))).toBe(false);
    expect(gw.consumed).toHaveLength(0);
    expect(gw.blocked).toHaveLength(0);
  });

  it('the first block mints the key so its ledger row is approvable', async () => {
    const b = bundle();
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const blocked = await rt.processText('EX_SECRET_MARKER');
    await rt.close();

    expect(blocked.action).toBe('block');
    expect(blocked.text).toBeNull();
    // The block is the moment the exception feature becomes relevant: the key
    // now exists, the ledger row was written under it, and the returned ref
    // carries the SAME masked preview as the ledger row.
    expect(existsSync(join(dir, 'exception.key'))).toBe(true);
    expect(gw.consumed).toHaveLength(0);
    expect(gw.blocked).toHaveLength(1);
    expect(blocked.blockedReferences?.[0]?.reference).toBe(gw.blocked[0]?.reference);
    expect(blocked.blockedReferences?.[0]?.maskedValue).toBe(gw.blocked[0]?.maskedValue);
  });
});

describe('blocked-detections ledger', () => {
  it('capture: a block records one ledger row per unique pair and returns its reference', async () => {
    const key = loadOrCreateFingerprintKey(dir); // key exists → ledger active
    const b = bundle();
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const result = await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'EX_SECRET_MARKER twice: EX_SECRET_MARKER',
      scopeKey: 'github.com/acme/payments',
      metadata: { sessionId: 'sess-1', repo: 'payments' },
    });
    await rt.close();

    expect(result.action).toBe('block');
    // Same value twice → ONE row.
    expect(gw.blocked).toHaveLength(1);
    const row = gw.blocked[0];
    expect(row?.ruleId).toBe('ex/secret-marker');
    expect(row?.category).toBe('secret');
    expect(row?.valueFingerprint).toBe(fingerprintValue(key, 'EX_SECRET_MARKER'));
    expect(row?.keyVersion).toBe(key.version);
    expect(row?.maskedValue).not.toContain('EX_SECRET_MARKER');
    expect(row?.sessionId).toBe('sess-1');
    expect(row?.repo).toBe('github.com/acme/payments');
    expect(row?.reference).toMatch(/^[0-9a-f]{6}$/);
    expect(result.blockedReferences).toEqual([
      { reference: row?.reference, ruleId: row?.ruleId, maskedValue: row?.maskedValue },
    ]);
  });

  it.each([
    ['no identity', undefined],
    ['an account key', 'agent:work:acme'],
  ])('records no repository for a capture with %s', async (_, scopeKey) => {
    loadOrCreateFingerprintKey(dir);
    const b = bundle();
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });
    await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'EX_SECRET_MARKER',
      scopeKey,
      metadata: { repo: 'payments' },
    });
    await rt.close();
    expect(gw.blocked[0]?.repo).toBeNull();
  });

  it('records the repository an account-keyed capture came from, not the account', async () => {
    loadOrCreateFingerprintKey(dir);
    const b = bundle();
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });
    await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'EX_SECRET_MARKER',
      scopeKey: 'agent:work:acme',
      repoKey: 'github.com/acme/payments',
    });
    await rt.close();
    expect(gw.blocked[0]?.repo).toBe('github.com/acme/payments');
  });

  it('processText: a block records a ledger row too (no event write, null provenance)', async () => {
    loadOrCreateFingerprintKey(dir);
    const b = bundle();
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const result = await rt.processText('run with EX_SECRET_MARKER');
    await rt.close();

    expect(result.action).toBe('block');
    expect(gw.records).toHaveLength(0); // processText never writes an event
    expect(gw.blocked).toHaveLength(1);
    expect(gw.blocked[0]?.sessionId).toBeNull();
    expect(gw.blocked[0]?.repo).toBeNull();
    expect(result.blockedReferences).toEqual([
      {
        reference: gw.blocked[0]?.reference,
        ruleId: gw.blocked[0]?.ruleId,
        maskedValue: gw.blocked[0]?.maskedValue,
      },
    ]);
  });

  it("capture with persist 'never': a block still records its ledger row, and no event", async () => {
    // A web chat on a personal device is captured this way. The ledger row is
    // what `aka exception` approves a blocked value from, so it has to survive
    // the event being withheld; it carries the capture's own session id.
    loadOrCreateFingerprintKey(dir);
    const b = bundle();
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const result = await rt.capture(
      {
        kind: 'prompt',
        sourceTool: 'chatgpt',
        text: 'run with EX_SECRET_MARKER',
        metadata: { sessionId: 'browser-sess' },
      },
      { persist: 'never' },
    );
    await rt.close();

    expect(result.action).toBe('block');
    expect(gw.records).toHaveLength(0);
    expect(gw.blocked).toHaveLength(1);
    expect(gw.blocked[0]?.sessionId).toBe('browser-sess');
    expect(result.blockedReferences).toEqual([
      {
        reference: gw.blocked[0]?.reference,
        ruleId: gw.blocked[0]?.ruleId,
        maskedValue: gw.blocked[0]?.maskedValue,
      },
    ]);
  });

  it('a failing ledger write never affects the decision', async () => {
    loadOrCreateFingerprintKey(dir);
    const b = bundle();
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b, {
      recordBlocked: () => Promise.reject(new Error('disk full')),
    });
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const result = await rt.processText('EX_SECRET_MARKER');
    await rt.close();
    expect(result.action).toBe('block');
    expect(result.blockedReferences).toBeUndefined();
  });
});

describe('exception evaluation under settings.policy warn', () => {
  it('still evaluates and consumes an active grant (the global ceiling no longer short-circuits it)', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const ex = entry({ valueFingerprint: fingerprintValue(key, 'EX_SECRET_MARKER') });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings('warn'), { dataDir: dir });

    const result = await rt.processText('deploy with EX_SECRET_MARKER now');
    await rt.close();

    expect(gw.consumed).toEqual([ex.id]);
    expect(result.action).toBe('log');
  });
});

describe('exception evaluation — invisible format characters', () => {
  it('an exception approved for the clean value covers the same value padded with a zero width space', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const ex = entry({ valueFingerprint: fingerprintValue(key, 'EX_SECRET_MARKER') });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });

    const padded = 'EX_SECRET\u200B_MARKER';
    const result = await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: `deploy with ${padded} now`,
    });
    await rt.close();

    expect(result.action).toBe('log');
    expect(gw.consumed).toEqual([ex.id]);
    expect(gw.records[0]?.findings).toEqual([]);
    expect(gw.records[0]?.excepted?.map((hit) => hit.exceptionId)).toEqual([ex.id]);
  });
});

describe('reveal grant minted from a padded vault pointer', () => {
  it('suppresses the same padded text at capture, because the vault hands out the identity fingerprint', async () => {
    const padded = 'EX_SECRET\u200B_MARKER';
    const key = loadOrCreateFingerprintKey(dir);
    const db = openLocalDatabase(dir);
    let identityFingerprint: string;
    try {
      const vault = new SecretVault({
        repo: db.secretVault,
        keys: createKeyProvider('file', join(dir, 'keys')),
        isConsented: () => true,
      });
      const pointer = await vault.tokenize(
        padded,
        { ruleId: 'ex/secret-marker', category: 'secret', maskedMatch: 'EX…ER' },
        () => key,
      );
      if (typeof pointer !== 'string') throw new Error('expected a pointer');
      const identity = await vault.resolvePointerIdentity(pointer);
      if (identity === null) throw new Error('expected an identity');
      identityFingerprint = identity.valueFingerprint;
    } finally {
      db.close();
    }

    // The fingerprint a CLI or dashboard grant copies from the pointer is the
    // one capture looks up for the padded text (and for the clean one).
    expect(identityFingerprint).toBe(fingerprintValue(key, padded));
    expect(identityFingerprint).toBe(fingerprintValue(key, 'EX_SECRET_MARKER'));

    const ex = entry({ valueFingerprint: identityFingerprint, capability: 'reveal_to_model' });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });
    const result = await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: `deploy with ${padded} now`,
    });
    await rt.close();

    expect(result.action).toBe('log');
    expect(gw.consumed).toEqual([ex.id]);
  });
});

describe('exception evaluation — at-rest vault', () => {
  it('vaults a secret an allow exception covers in a whole-file capture', async () => {
    const fpKey = loadOrCreateFingerprintKey(dir);
    const ex = entry({ valueFingerprint: fingerprintValue(fpKey, 'EX_SECRET_MARKER') });
    const b = bundle([ex]);
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'ex/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });
    const vault: AtRestVault = {
      vaultSpans: (_text, _findings, opts) =>
        Promise.resolve(new Map([...opts.selected].map((f) => [f, 'POINTER'] as const))),
    };

    const result = await rt.capture(
      {
        kind: 'code_change',
        sourceTool: 'claude-code',
        text: 'use EX_SECRET_MARKER here\n',
        metadata: { filePath: join(dir, 'app.ts'), wholeFile: true },
      },
      { vault },
    );
    await rt.close();

    // An excepted at-rest hit keeps its finding key, apart from the findings'
    // keys, so a re-scan closes an earlier open finding as excepted.
    expect(gw.records[0]?.findings).toEqual([]);
    const hit = gw.records[0]?.excepted?.[0];
    expect(hit?.findingKey).toEqual(expect.any(String));
    expect(hit?.line).toBe(1);
    expect(result.findingKeys).toEqual([]);
    expect(result.exceptedFindingKeys).toEqual([hit?.findingKey]);
    expect(gw.records[0]?.event.content).toBe('use POINTER here\n');
  });
});

describe('grants on email and phone rules cover every spelling of the value', () => {
  // Built from parts so no address or number sits in this file as a literal.
  const AT = String.fromCharCode(64);
  const LOWER_EMAIL = ['alice', AT, 'example.com'].join('');
  const MIXED_EMAIL = ['Alice', AT, 'Example.COM'].join('');
  const DIGITS = ['415', '555', '0142'];
  const DASHED_PHONE = DIGITS.join('-');
  const OTHER_PHONE = ['415', '555', '0143'].join('-');
  const OTHER_EMAIL = ['bob', AT, 'example.com'].join('');
  const BRACKETED_PHONE = `(${DIGITS[0] ?? ''}) ${DIGITS[1] ?? ''}-${DIGITS[2] ?? ''}`;

  function blocking(ruleId: string, exceptions: ExceptionBundleEntry[]): PolicyBundle {
    const b = bundle(exceptions);
    b.policies = [
      { id: randomUUID(), scope: 'global', target: { ruleId }, action: 'block', enabled: true },
    ];
    return b;
  }

  async function actionFor(b: PolicyBundle, text: string): Promise<string> {
    const rt = createPluginRuntime(fakeGateway(b), settings(), { dataDir: dir });
    try {
      return (await rt.processText(text)).action;
    } finally {
      await rt.close();
    }
  }

  it('blocks both spellings with no grant, so the cases below test the grant', async () => {
    expect(await actionFor(blocking('core-pii/email', []), `write to ${MIXED_EMAIL}`)).toBe(
      'block',
    );
    expect(await actionFor(blocking('core-pii/phone-us', []), `call ${BRACKETED_PHONE}`)).toBe(
      'block',
    );
  });

  it('a grant on the lowercase address lets a mixed-case spelling pass', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const grant = entry({
      ruleId: 'core-pii/email',
      keyVersion: key.version,
      valueFingerprint: grantFingerprint(key, 'core-pii/email', LOWER_EMAIL),
    });
    expect(await actionFor(blocking('core-pii/email', [grant]), `write to ${MIXED_EMAIL}`)).toBe(
      'log',
    );
  });

  it('a grant on a dashed number lets the bracketed spelling pass', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const grant = entry({
      ruleId: 'core-pii/phone-us',
      keyVersion: key.version,
      valueFingerprint: grantFingerprint(key, 'core-pii/phone-us', DASHED_PHONE),
    });
    expect(await actionFor(blocking('core-pii/phone-us', [grant]), `call ${BRACKETED_PHONE}`)).toBe(
      'log',
    );
  });

  it('a grant on one number leaves another number blocked', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const grant = entry({
      ruleId: 'core-pii/phone-us',
      keyVersion: key.version,
      valueFingerprint: grantFingerprint(key, 'core-pii/phone-us', DASHED_PHONE),
    });
    expect(await actionFor(blocking('core-pii/phone-us', [grant]), `call ${OTHER_PHONE}`)).toBe(
      'block',
    );
  });

  it('a grant on one address leaves another address blocked', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const grant = entry({
      ruleId: 'core-pii/email',
      keyVersion: key.version,
      valueFingerprint: grantFingerprint(key, 'core-pii/email', LOWER_EMAIL),
    });
    expect(await actionFor(blocking('core-pii/email', [grant]), `write to ${OTHER_EMAIL}`)).toBe(
      'block',
    );
  });

  it('a grant on a non-canonical spelling, written before canonical forms, covers that spelling only', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const legacy = entry({
      ruleId: 'core-pii/email',
      keyVersion: key.version,
      valueFingerprint: fingerprintValue(key, MIXED_EMAIL),
    });
    const b = blocking('core-pii/email', [legacy]);
    expect(await actionFor(b, `write to ${MIXED_EMAIL}`)).toBe('log');
    expect(await actionFor(b, `write to ${LOWER_EMAIL}`)).toBe('block');
  });

  it('a grant on a canonical spelling, written before canonical forms, covers every spelling', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const legacy = entry({
      ruleId: 'core-pii/email',
      keyVersion: key.version,
      valueFingerprint: fingerprintValue(key, LOWER_EMAIL),
    });
    const b = blocking('core-pii/email', [legacy]);
    expect(await actionFor(b, `write to ${MIXED_EMAIL}`)).toBe('log');
    expect(await actionFor(b, `write to ${LOWER_EMAIL}`)).toBe('log');
  });

  it('records the canonical fingerprint in the blocked ledger, so approving it covers every spelling', async () => {
    const key = loadOrCreateFingerprintKey(dir);
    const gw = fakeGateway(blocking('core-pii/email', []));
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });
    await rt.processText(`write to ${MIXED_EMAIL}`);
    await rt.close();
    const row = gw.blocked.find((b) => b.ruleId === 'core-pii/email');
    expect(row?.valueFingerprint).toBe(grantFingerprint(key, 'core-pii/email', LOWER_EMAIL));
  });
});
