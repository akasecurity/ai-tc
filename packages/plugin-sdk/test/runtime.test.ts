import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { overlayManagedSettings } from '@akasecurity/persistence';
import type { PolicyBundle, Rule, WorkspaceSettings } from '@akasecurity/schema';
import { MANAGED_SETTINGS_SPEC_VERSION } from '@akasecurity/schema';
import { describe, expect, it } from 'vitest';

import type { CaptureRecord, DataGateway } from '../src/data-gateway.ts';
import { contentHashOf } from '../src/events.ts';
import { assertRawFree } from '../src/raw-egress.ts';
import { registerRulePack } from '../src/rule-packs.ts';
import { createPluginRuntime } from '../src/runtime.ts';

// Markers resolved by DEFAULT_ACTIONS (secret: warn, pii: warn) when the
// bundle carries no explicit policy. Registered into the global bundled packs.
registerRulePack('test-pack', [
  {
    specVersion: 1,
    id: 'test/secret-marker',
    name: 'Test secret marker',
    category: 'secret',
    severity: 'critical',
    matcher: { type: 'keyword', keywords: ['SECRET_MARKER'] },
    examples: ['SECRET_MARKER'],
  },
  {
    specVersion: 1,
    id: 'test/pii-marker',
    name: 'Test PII marker',
    category: 'pii',
    severity: 'medium',
    matcher: { type: 'keyword', keywords: ['PII_MARKER'] },
    examples: ['PII_MARKER'],
  },
  // Two markers whose spans PARTIALLY overlap on the text below — neither
  // contains the other, and each carries bytes the other does not. That is the
  // shape redact()'s region folding has to survive; a containment pair would
  // pass whether or not the folding worked.
  {
    specVersion: 1,
    id: 'test/overlap-left',
    name: 'Test overlap left',
    category: 'secret',
    severity: 'critical',
    matcher: { type: 'keyword', keywords: ['AAA_BBB'] },
    examples: ['AAA_BBB'],
  },
  {
    specVersion: 1,
    id: 'test/overlap-right',
    name: 'Test overlap right',
    category: 'pii',
    severity: 'low',
    matcher: { type: 'keyword', keywords: ['BBB_CCC'] },
    examples: ['BBB_CCC'],
  },
]);

// A rule that exists ONLY in a pulled bundle (not in the bundled packs), used to
// prove getPolicyBundle().rules are registered into the engine.
const PULLED_RULE: Rule = {
  specVersion: 1,
  id: 'pulled/secret-marker',
  name: 'Pulled secret marker',
  category: 'secret',
  severity: 'critical',
  matcher: { type: 'keyword', keywords: ['PULLED_MARKER'], caseSensitive: false },
  examples: ['PULLED_MARKER'],
};

function settings(policy: 'redact' | 'warn' = 'redact'): WorkspaceSettings {
  return {
    specVersion: 1,
    runMode: 'standalone',
    policy,
    historicalAccess: 'session-only',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
  };
}

function bundle(rules: Rule[] = []): PolicyBundle {
  return {
    version: 'test',
    policies: [],
    rules,
    customKeywords: [],
    fetchedAt: new Date().toISOString(),
  };
}

// A fake gateway: returns a fixed bundle and records every recordCapture call.
function fakeGateway(b: PolicyBundle): DataGateway & { records: CaptureRecord[] } {
  const records: CaptureRecord[] = [];
  return {
    records,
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
    consumeException: () => Promise.resolve(false),
    recordBlockedDetection: () => Promise.resolve(),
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

describe('createPluginRuntime — decisions from the pulled bundle (DEFAULT_ACTIONS fallback)', () => {
  it('passes benign text through as log', async () => {
    const rt = createPluginRuntime(fakeGateway(bundle()), settings());
    expect(await rt.processText('nothing to see here')).toMatchObject({
      action: 'log',
      text: 'nothing to see here',
    });
    await rt.close();
  });

  it('warns on secrets by default (severity-floor cold start)', async () => {
    const rt = createPluginRuntime(fakeGateway(bundle()), settings());
    const result = await rt.processText('deploy with SECRET_MARKER now');
    expect(result.action).toBe('warn');
    expect(result.text).toBe('deploy with SECRET_MARKER now');
    expect(result.findings.map((f) => f.ruleId)).toContain('test/secret-marker');
    await rt.close();
  });

  it('warns on PII by default (severity-floor cold start)', async () => {
    const rt = createPluginRuntime(fakeGateway(bundle()), settings());
    expect(await rt.processText('contact PII_MARKER please')).toMatchObject({
      action: 'warn',
      text: 'contact PII_MARKER please',
    });
    await rt.close();
  });

  it('per-category policy still hard-enforces under settings.policy warn (ceiling retired)', async () => {
    const rt = createPluginRuntime(
      fakeGateway({
        ...bundle(),
        policies: [
          {
            id: randomUUID(),
            scope: 'global',
            target: { category: 'secret' },
            action: 'block',
            enabled: true,
          },
        ],
      }),
      settings('warn'),
    );
    const result = await rt.processText('deploy with SECRET_MARKER now');
    expect(result.action).toBe('block');
    expect(result.text).toBeNull();
    await rt.close();
  });
});

// A ruleId-targeted policy is how the standalone gateway carries a detection's
// per-detection Monitor/Warn/Redact/Block assignment (installed_packs.policy_id)
// into enforcement. It must win over both the category default and an explicit
// category policy — otherwise "set this detection to Monitor" never takes effect.
describe('createPluginRuntime — per-detection (ruleId-targeted) policies', () => {
  function bundleWithPolicies(policies: PolicyBundle['policies']): PolicyBundle {
    return { ...bundle(), policies };
  }

  it('downgrades a would-be block to log when the rule is set to Monitor', async () => {
    const rt = createPluginRuntime(
      fakeGateway(
        bundleWithPolicies([
          {
            id: '11111111-1111-4111-8111-111111111111',
            scope: 'global',
            target: { ruleId: 'test/secret-marker' },
            action: 'log',
            enabled: true,
          },
        ]),
      ),
      settings(),
    );
    // Without the ruleId policy this secret would warn (DEFAULT_ACTIONS); the
    // Monitor assignment takes it down to log.
    expect(await rt.processText('deploy with SECRET_MARKER now')).toMatchObject({
      action: 'log',
      text: 'deploy with SECRET_MARKER now',
    });
    await rt.close();
  });

  it('a ruleId policy beats an explicit category policy for the same category', async () => {
    const rt = createPluginRuntime(
      fakeGateway(
        bundleWithPolicies([
          {
            id: '22222222-2222-4222-8222-222222222222',
            scope: 'global',
            target: { category: 'secret' },
            action: 'block',
            enabled: true,
          },
          {
            id: '33333333-3333-4333-8333-333333333333',
            scope: 'global',
            target: { ruleId: 'test/secret-marker' },
            action: 'log',
            enabled: true,
          },
        ]),
      ),
      settings(),
    );
    expect((await rt.processText('deploy with SECRET_MARKER now')).action).toBe('log');
    await rt.close();
  });

  it('falls back to the category default when the ruleId policy is disabled', async () => {
    const rt = createPluginRuntime(
      fakeGateway(
        bundleWithPolicies([
          {
            id: '44444444-4444-4444-8444-444444444444',
            scope: 'global',
            target: { ruleId: 'test/secret-marker' },
            action: 'log',
            enabled: false,
          },
        ]),
      ),
      settings(),
    );
    // Disabled → ignored → secret warns via DEFAULT_ACTIONS.
    expect((await rt.processText('deploy with SECRET_MARKER now')).action).toBe('warn');
    await rt.close();
  });

  it('collapses mixed Block + Monitor detections in one input to the worst action (block)', async () => {
    const rt = createPluginRuntime(
      fakeGateway(
        bundleWithPolicies([
          {
            id: '55555555-5555-4555-8555-555555555555',
            scope: 'global',
            target: { ruleId: 'test/secret-marker' },
            action: 'block',
            enabled: true,
          },
          {
            id: '66666666-6666-4666-8666-666666666666',
            scope: 'global',
            target: { ruleId: 'test/pii-marker' },
            action: 'log',
            enabled: true,
          },
        ]),
      ),
      settings(),
    );
    // One input trips both a Block detection and a Monitor detection → block wins.
    const result = await rt.processText('SECRET_MARKER and PII_MARKER together');
    expect(result.action).toBe('block');
    expect(result.text).toBeNull();
    await rt.close();
  });
});

describe('rules pull', () => {
  it('detects with rules pulled from the bundle (not just bundled packs)', async () => {
    const rt = createPluginRuntime(fakeGateway(bundle([PULLED_RULE])), settings());
    const result = await rt.processText('ship PULLED_MARKER today');
    expect(result.action).toBe('warn');
    expect(result.findings.map((f) => f.ruleId)).toContain('pulled/secret-marker');
    await rt.close();
  });
});

describe('rulesComplete — the bundle rules replace the compiled-in packs', () => {
  it('scans ONLY the bundle rules when the bundle marks them complete', async () => {
    const complete = { ...bundle([PULLED_RULE]), rulesComplete: true };
    const rt = createPluginRuntime(fakeGateway(complete), settings());
    // The bundled test-pack marker is NOT in the complete ruleset → passes through.
    expect(await rt.processText('deploy with SECRET_MARKER now')).toMatchObject({
      action: 'log',
      text: 'deploy with SECRET_MARKER now',
    });
    // The snapshot rule still detects.
    const result = await rt.processText('ship PULLED_MARKER today');
    expect(result.action).toBe('warn');
    expect(result.findings.map((f) => f.ruleId)).toContain('pulled/secret-marker');
    await rt.close();
  });

  it('respects a complete-and-empty ruleset (user disabled every pack)', async () => {
    const rt = createPluginRuntime(fakeGateway({ ...bundle([]), rulesComplete: true }), settings());
    expect(await rt.processText('deploy with SECRET_MARKER now')).toMatchObject({
      action: 'log',
      text: 'deploy with SECRET_MARKER now',
    });
    await rt.close();
  });

  it('keeps bundled packs when rulesComplete is absent (historical composition)', async () => {
    const rt = createPluginRuntime(fakeGateway(bundle([])), settings());
    const result = await rt.processText('deploy with SECRET_MARKER now');
    expect(result.action).toBe('warn');
    await rt.close();
  });
});

describe('ruleNames — the name of each rule that matched', () => {
  it('names a pulled rule by the name it declares', async () => {
    const rt = createPluginRuntime(fakeGateway(bundle([PULLED_RULE])), settings());
    const result = await rt.processText('ship PULLED_MARKER today');
    expect(result.ruleNames).toEqual({ 'pulled/secret-marker': 'Pulled secret marker' });
    await rt.close();
  });

  it('carries no names when nothing matched', async () => {
    const rt = createPluginRuntime(fakeGateway(bundle([PULLED_RULE])), settings());
    expect((await rt.processText('nothing here')).ruleNames).toBeUndefined();
    await rt.close();
  });
});

// The collapse across a capture's findings used to index a hand-listed
// worst-first array private to the runtime; it now asks the one schema ladder.
// The orderings are the same fact, so the only thing worth pinning is that the
// fact did not move: strongest wins, whichever finding carries it.
describe('decision collapse — strongest action wins', () => {
  const rungs = [
    { weaker: 'allow', stronger: 'log' },
    { weaker: 'log', stronger: 'warn' },
    { weaker: 'warn', stronger: 'redact' },
    { weaker: 'redact', stronger: 'block' },
  ] as const;

  for (const { weaker, stronger } of rungs) {
    it(`picks ${stronger} over ${weaker}, whichever finding carries it`, async () => {
      // Run it both ways round: the collapse must not depend on the order the
      // scan happened to emit the findings in.
      for (const [secretAction, piiAction] of [
        [stronger, weaker],
        [weaker, stronger],
      ] as const) {
        const b = bundle();
        b.policies = [
          {
            id: randomUUID(),
            scope: 'global',
            target: { ruleId: 'test/secret-marker' },
            action: secretAction,
            enabled: true,
          },
          {
            id: randomUUID(),
            scope: 'global',
            target: { ruleId: 'test/pii-marker' },
            action: piiAction,
            enabled: true,
          },
        ];
        const rt = createPluginRuntime(fakeGateway(b), settings());
        const result = await rt.processText('deploy with SECRET_MARKER and PII_MARKER now');
        await rt.close();
        expect(result.action).toBe(stronger);
      }
    });
  }

  it("floors at 'log' when every finding resolved to allow", async () => {
    // 'allow' is weaker than the floor the collapse starts from, so a capture
    // made entirely of allowed findings still reports the benign 'log' — an
    // allowed value is recorded, never announced as an enforcement decision.
    const b = bundle();
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { category: 'secret' },
        action: 'allow',
        enabled: true,
      },
    ];
    const rt = createPluginRuntime(fakeGateway(b), settings());
    const result = await rt.processText('deploy with SECRET_MARKER now');
    await rt.close();
    expect(result.action).toBe('log');
    expect(result.findings).toHaveLength(1);
  });
});

describe('capture', () => {
  it('records the event + masked findings and returns the same decision', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    const result = await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'deploy with SECRET_MARKER now',
    });
    expect(result.action).toBe('warn');
    await rt.close();

    expect(gw.records).toHaveLength(1);
    const record = gw.records[0];
    expect(record?.findings).toHaveLength(1);
    expect(record?.findings[0]?.ruleId).toBe('test/secret-marker');
    expect(record?.findings[0]?.actionTaken).toBe('warn');
    // The raw secret is masked before it reaches the gateway.
    expect(record?.findings[0]?.maskedMatch).not.toContain('SECRET_MARKER');
    // Warn only warns: the value crossed intact, so the stored record shows it
    // intact. Masking here would describe a stricter capture than the one that
    // happened. content_hash is of the original either way.
    expect(record?.event.content).toBe('deploy with SECRET_MARKER now');
    expect(record?.event.contentHash).toBe(contentHashOf('deploy with SECRET_MARKER now'));
  });

  it('masks the at-rest content only for findings whose own action is redact or stronger', async () => {
    const b = bundle();
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'test/secret-marker' },
        action: 'redact',
        enabled: true,
      },
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'test/pii-marker' },
        action: 'log',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings());
    const text = 'deploy with SECRET_MARKER and PII_MARKER now';
    await rt.capture({ kind: 'prompt', sourceTool: 'claude-code', text });
    await rt.close();

    const content = gw.records[0]?.event.content;
    // The redacted detection's span is gone...
    expect(content).not.toContain('SECRET_MARKER');
    // ...and the positive control on the SAME bytes: a Monitor detection was
    // asked to log the value, not strip it, so its span is still there. Without
    // this the absence assertion above would also pass on an empty string.
    expect(content).toContain('PII_MARKER');
    expect(content).toContain('[REDACTED:SECRET]');
    // Hashed over the ORIGINAL, whatever was masked.
    expect(gw.records[0]?.event.contentHash).toBe(contentHashOf(text));
  });

  it('masks a block-action finding at rest — block outranks redact', async () => {
    const b = bundle();
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'test/secret-marker' },
        action: 'block',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings());
    await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'deploy with SECRET_MARKER now',
    });
    await rt.close();

    const content = gw.records[0]?.event.content;
    expect(content).not.toContain('SECRET_MARKER');
    // Positive control on the same bytes: the surrounding text survived, so the
    // absence above is a mask and not an empty or wholesale-destroyed record.
    expect(content).toContain('deploy with ');
    expect(content).toContain('[REDACTED:SECRET]');
  });

  // engine.redact() folds OVERLAPPING findings into one region covering their
  // union, so narrowing the input to the redact-or-stronger findings could in
  // principle leave a masked span only PARTLY covered — a security regression
  // that would read as a smaller placeholder. It cannot: every finding handed
  // to redact() lies wholly inside a region, and dropping the log-action
  // neighbour only shrinks the region back to the masked span itself.
  it('fully masks a redact-action span that overlaps a log-action span', async () => {
    const b = bundle();
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'test/overlap-left' },
        action: 'redact',
        enabled: true,
      },
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: 'test/overlap-right' },
        action: 'log',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings());
    // 'AAA_BBB' spans [2,9) and 'BBB_CCC' spans [6,13): they share 'BBB' and
    // each keeps bytes of its own.
    const text = 'x AAA_BBB_CCC y';
    const result = await rt.capture({ kind: 'prompt', sourceTool: 'claude-code', text });
    await rt.close();

    // Both rules matched, at their own actions.
    const byRule = new Map(gw.records[0]?.findings.map((f) => [f.ruleId, f.actionTaken] as const));
    expect(byRule.get('test/overlap-left')).toBe('redact');
    expect(byRule.get('test/overlap-right')).toBe('log');
    const content = gw.records[0]?.event.content;
    // Not one character of the redact-action span survives — neither its own
    // head 'AAA' nor the 'BBB' it shares with the log-action span.
    expect(content).not.toContain('AAA');
    expect(content).not.toContain('BBB');
    expect(content).toContain('[REDACTED:SECRET]');
    // Positive controls on the same bytes: the record is a real masked capture
    // rather than an empty or wholesale-destroyed one, the log-action span's
    // own tail survived, and the capture itself did redact.
    expect(content).toContain('x ');
    expect(content).toContain('_CCC y');
    expect(result.action).toBe('redact');
  });

  it('records each finding at its own action, not the capture-wide decision', async () => {
    const b = bundle();
    b.policies = [
      {
        id: randomUUID(),
        scope: 'global',
        target: { category: 'secret' },
        action: 'block',
        enabled: true,
      },
      {
        id: randomUUID(),
        scope: 'global',
        target: { category: 'pii' },
        action: 'warn',
        enabled: true,
      },
    ];
    const gw = fakeGateway(b);
    const rt = createPluginRuntime(gw, settings());
    const result = await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'deploy with SECRET_MARKER and PII_MARKER now',
    });
    await rt.close();

    // The capture as a whole collapses worst-first to 'block'...
    expect(result.action).toBe('block');
    // ...but the PII match only warns, so it is recorded as 'warn'.
    const byRule = new Map(gw.records[0]?.findings.map((f) => [f.ruleId, f.actionTaken] as const));
    expect(byRule.get('test/secret-marker')).toBe('block');
    expect(byRule.get('test/pii-marker')).toBe('warn');
  });

  it('stamps the supplied occurredAt on the event (historical backfill)', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    const occurredAt = '2026-05-01T09:00:00.000Z';
    await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'SECRET_MARKER',
      occurredAt,
    });
    await rt.close();
    expect(gw.records[0]?.event.occurredAt).toBe(occurredAt);
  });

  it("persist 'with-findings' skips benign text but records hits", async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture(
      { kind: 'prompt', sourceTool: 'claude-code', text: 'nothing here' },
      {
        persist: 'with-findings',
      },
    );
    expect(gw.records).toHaveLength(0); // benign → nothing stored
    await rt.capture(
      { kind: 'prompt', sourceTool: 'claude-code', text: 'SECRET_MARKER' },
      {
        persist: 'with-findings',
      },
    );
    expect(gw.records).toHaveLength(1); // a hit → recorded
    await rt.close();
  });

  it('records a clean capture marked for forwarding, cut to the cap', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    const text = `${'a'.repeat(9)}\u{1F600}tail`;
    await rt.capture(
      { kind: 'response', sourceTool: 'claude-code', text },
      { persist: 'with-findings', forward: { maxChars: 10 } },
    );
    await rt.close();
    expect(gw.records).toHaveLength(1);
    const event = gw.records[0]?.event;
    // The cut would split the emoji's surrogate pair, so it stops one short.
    expect(event?.content).toBe('a'.repeat(9));
    expect(event?.metadata?.contentTruncatedFrom).toBe(text.length);
    expect(event?.contentHash).toBe(contentHashOf(text));
    expect(gw.records[0]?.reviewCandidates).toBeUndefined();
  });

  it('records a short clean capture marked for forwarding whole, with no truncation marker', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture(
      { kind: 'response', sourceTool: 'claude-code', text: 'nothing here' },
      { persist: 'with-findings', forward: { maxChars: 100 } },
    );
    await rt.close();
    expect(gw.records[0]?.event.content).toBe('nothing here');
    expect(gw.records[0]?.event.metadata?.contentTruncatedFrom).toBeUndefined();
  });

  it('names the length a caller cut the text from', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture(
      { kind: 'response', sourceTool: 'claude-code', text: 'already cut' },
      { persist: 'with-findings', forward: { maxChars: 11, truncatedFrom: 500 } },
    );
    await rt.close();
    expect(gw.records[0]?.event.content).toBe('already cut');
    expect(gw.records[0]?.event.metadata?.contentTruncatedFrom).toBe(500);
  });

  it('records a marked capture with findings exactly as an unmarked one, uncut', async () => {
    const text = `SECRET_MARKER ${'x'.repeat(50)}`;
    const marked = fakeGateway(bundle());
    const plain = fakeGateway(bundle());
    for (const [gw, forward] of [
      [marked, { maxChars: 5 }],
      [plain, undefined],
    ] as const) {
      const rt = createPluginRuntime(gw, settings());
      await rt.capture(
        { kind: 'response', sourceTool: 'claude-code', text },
        { persist: 'with-findings', ...(forward ? { forward } : {}) },
      );
      await rt.close();
    }
    expect(marked.records[0]?.event.content).toBe(plain.records[0]?.event.content);
    expect(marked.records[0]?.event.metadata?.contentTruncatedFrom).toBeUndefined();
  });

  it("hands each finding's raw value to the gateway beside the event, never on it", async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'SECRET_MARKER and PII_MARKER and SECRET_MARKER',
    });
    await rt.close();
    const record = gw.records[0];
    expect(record?.reviewCandidates).toEqual([
      { ruleId: 'test/secret-marker', value: 'SECRET_MARKER' },
      { ruleId: 'test/pii-marker', value: 'PII_MARKER' },
    ]);
    expect(JSON.stringify(record?.event)).not.toContain('reviewValues');
  });

  it("persist 'never' records nothing, found or not, and enforces as the default does", async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    const benign = await rt.capture(
      { kind: 'prompt', sourceTool: 'claude-code', text: 'nothing here' },
      { persist: 'never' },
    );
    const hit = await rt.capture(
      { kind: 'prompt', sourceTool: 'claude-code', text: 'SECRET_MARKER' },
      { persist: 'never' },
    );
    expect(gw.records).toHaveLength(0);
    // The control: the same text under the default is recorded, and is given
    // the same decision, so 'never' changed the write and nothing else.
    const recorded = await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'SECRET_MARKER',
    });
    await rt.close();
    expect(gw.records).toHaveLength(1);
    expect(benign.findings).toHaveLength(0);
    expect(hit.findings.length).toBeGreaterThan(0);
    expect(hit.action).toBe(recorded.action);
    expect(hit.text).toBe(recorded.text);
  });
});

describe('capture — added-latency measurement (metadata.inspectionMs)', () => {
  it('stamps a whole-millisecond measurement on a live capture', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture({ kind: 'prompt', sourceTool: 'claude-code', text: 'SECRET_MARKER' });
    await rt.close();

    const inspectionMs = gw.records[0]?.event.metadata?.inspectionMs;
    // Asserted as a SHAPE, never against an elapsed budget — what a scan costs
    // is the runner's business, and a millisecond ceiling here would be a
    // measurement of the machine rather than of this code.
    expect(typeof inspectionMs).toBe('number');
    expect(Number.isInteger(inspectionMs)).toBe(true);
    expect(inspectionMs).toBeGreaterThanOrEqual(0);
  });

  it('leaves it absent on a REPLAYED capture (one carrying its own occurredAt)', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'SECRET_MARKER',
      occurredAt: '2026-05-01T09:00:00.000Z',
    });
    await rt.close();

    // The transcript backfill and the worktree scan both pass occurredAt.
    // Their scan duration is latency no host session waited on, so timing them
    // would mix background work into a p50 that answers what inspection costs
    // a live session. Absent, never 0 — a 0 is a real measurement of a real
    // capture, and the read side has to be able to tell the two apart.
    expect(gw.records[0]?.event.metadata?.inspectionMs).toBeUndefined();
  });

  it('carries the measurement alongside metadata the caller supplied, without dropping it', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture({
      kind: 'code_change',
      sourceTool: 'claude-code',
      text: 'SECRET_MARKER',
      metadata: { filePath: 'src/app.ts', repo: 'acme/app' },
    });
    await rt.close();

    const metadata = gw.records[0]?.event.metadata;
    expect(metadata?.filePath).toBe('src/app.ts');
    expect(metadata?.repo).toBe('acme/app');
    expect(typeof metadata?.inspectionMs).toBe('number');
  });

  it("persists no measurement for a benign 'with-findings' capture — the sample is the RECORDED set, not the scanned one", async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture(
      { kind: 'tool_use', sourceTool: 'claude-code', text: 'nothing here' },
      { persist: 'with-findings' },
    );
    await rt.capture(
      { kind: 'tool_use', sourceTool: 'claude-code', text: 'SECRET_MARKER' },
      { persist: 'with-findings' },
    );
    await rt.close();

    // The clean capture ran the full ruleset and was still not recorded, so its
    // measurement reaches no reader. That is the sampling skew `capture()`
    // documents: whenever a LIVE capture is made at 'with-findings', the
    // recorded set is the findings-bearing subset, which does strictly more
    // work. Pinned so it cannot be silently widened (another kind moved onto
    // 'with-findings') or quietly closed without the wording moving.
    expect(gw.records).toHaveLength(1);
    expect(typeof gw.records[0]?.event.metadata?.inspectionMs).toBe('number');
  });

  it("persists no measurement for a benign 'with-findings' RESPONSE either — the skew follows the condition, not the kind", async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture(
      { kind: 'response', sourceTool: 'claude-code', text: 'nothing here' },
      { persist: 'with-findings' },
    );
    await rt.capture(
      { kind: 'response', sourceTool: 'claude-code', text: 'SECRET_MARKER' },
      { persist: 'with-findings' },
    );
    await rt.close();

    // Both post-tool-use hooks capture kind:'response' at 'with-findings' with
    // no occurredAt, so responses are timed and then dropped when clean —
    // exactly the tool_use case above. Pinning only tool_use would leave a kind
    // that is ALREADY in the widened state unguarded.
    expect(gw.records).toHaveLength(1);
    expect(gw.records[0]?.event.kind).toBe('response');
    expect(typeof gw.records[0]?.event.metadata?.inspectionMs).toBe('number');
  });

  it('records a benign capture too — the cost is the same whether anything was found', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture({ kind: 'prompt', sourceTool: 'claude-code', text: 'nothing here' });
    await rt.close();

    // A clean prompt still ran the full ruleset, so its latency belongs in the
    // p50; measuring only the captures that FOUND something would bias the
    // median toward the slower half of the population.
    expect(gw.records).toHaveLength(1);
    expect(typeof gw.records[0]?.event.metadata?.inspectionMs).toBe('number');
  });
});

describe('rulesetFingerprint', () => {
  it('is stable across runtimes over the same effective ruleset', async () => {
    const rt1 = createPluginRuntime(fakeGateway(bundle()), settings());
    const rt2 = createPluginRuntime(fakeGateway(bundle()), settings());
    expect(await rt1.rulesetFingerprint()).toBe(await rt2.rulesetFingerprint());
    await rt1.close();
    await rt2.close();
  });

  it('changes when the pulled bundle adds a rule', async () => {
    const without = createPluginRuntime(fakeGateway(bundle()), settings());
    const withPulled = createPluginRuntime(fakeGateway(bundle([PULLED_RULE])), settings());
    expect(await without.rulesetFingerprint()).not.toBe(await withPulled.rulesetFingerprint());
    await without.close();
    await withPulled.close();
  });

  it('returns a non-reusable nonce when the bundle pull fails (fail toward rescan)', async () => {
    const broken: DataGateway = {
      ...fakeGateway(bundle()),
      getPolicyBundle: () => Promise.reject(new Error('offline')),
    };
    const rt = createPluginRuntime(broken, settings());
    const first = await rt.rulesetFingerprint();
    expect(first).toMatch(/^unresolved-/);
    await rt.close();
  });
});

describe('runtime rule quarantine', () => {
  it('excludes a catastrophic pulled-pack regex rule from the active ruleset', async () => {
    // '(a+)+$' requires only 'a' characters and anchors at the end, so it
    // WOULD match a run of 'a's if it were registered — proving the finding's
    // absence below is the quarantine actually excluding the rule, not
    // coincidental non-matching.
    const evilRule: Rule = {
      specVersion: 1,
      id: 'pulled/evil-redos',
      name: 'evil redos',
      category: 'custom',
      severity: 'low',
      matcher: { type: 'regex', pattern: '(a+)+$', flags: 'g' },
    };
    const gw = fakeGateway({ ...bundle([evilRule]), rulesComplete: true });
    const rt = createPluginRuntime(gw, settings());

    const decision = await rt.processText('some text ending in aaaa');
    expect(decision.findings).toEqual([]);
    await rt.close();
  });
});

describe('capture — dedupe threading', () => {
  it("threads dedupe: 'content-hash' through to the gateway record", async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture(
      { kind: 'code_change', sourceTool: 'claude-code', text: 'SECRET_MARKER' },
      { persist: 'with-findings', dedupe: 'content-hash' },
    );
    expect(gw.records[0]?.dedupe).toBe('content-hash');
    await rt.close();
  });

  it('leaves dedupe unset on the live hook path', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture({ kind: 'prompt', sourceTool: 'claude-code', text: 'SECRET_MARKER' });
    expect(gw.records[0]?.dedupe).toBeUndefined();
    await rt.close();
  });
});

// The scope key is a LOCAL attribute. It reaches the gateway on the record,
// beside the event, so the local writer can store it, and never on the event
// itself, which is the wire shape a forwarding gateway sends as it is handed.
describe('capture — scope key threading', () => {
  const KEY = 'github.com/acme/widgets';
  // A replayed timestamp keeps the runtime from stamping `inspectionMs`, and a
  // finding-free text stamps no exception ids, so the event's metadata below is
  // the caller's plus the `correlationId` the event builder adds to every event.
  const OCCURRED_AT = '2026-10-01T00:00:00.000Z';

  it('hands the scope key to the gateway on the record, beside the event and never inside it', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'nothing to see here',
      occurredAt: OCCURRED_AT,
      metadata: { sessionId: 'sess-1' },
      scopeKey: KEY,
    });
    await rt.close();

    expect(gw.records).toHaveLength(1);
    expect(gw.records[0]?.scopeKey).toBe(KEY);
    // The event is untouched: its metadata is the caller's plus the builder's
    // correlation id, and the key appears nowhere in what a forwarding gateway
    // would serialise.
    expect(gw.records[0]?.event.metadata).toEqual({
      sessionId: 'sess-1',
      correlationId: expect.any(String) as string,
    });
    expect(JSON.stringify(gw.records[0]?.event)).not.toContain(KEY);
  });

  it('leaves the record without a scope key when the input carries none', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'nothing to see here',
      occurredAt: OCCURRED_AT,
    });
    await rt.close();

    // Absent, not `scopeKey: undefined`: a keyless capture builds the record
    // every caller built before the key existed.
    const record = gw.records[0];
    expect(record).toBeDefined();
    expect(Object.keys(record ?? {})).not.toContain('scopeKey');
  });
});

describe('capture — appliesTo file-context threading', () => {
  // A Python-only rule delivered via the pulled bundle, so this test does not
  // pollute the global bundled packs shared by other tests.
  const pyOnlyRule: Rule = {
    specVersion: 1,
    id: 'pulled/py-only-marker',
    name: 'Python-only marker',
    category: 'code_flaw',
    severity: 'high',
    matcher: { type: 'keyword', keywords: ['PY_ONLY_MARKER'], caseSensitive: false },
    appliesTo: { extensions: ['.py'] },
    examples: ['PY_ONLY_MARKER'],
  };

  it('gates a scoped rule by the capture metadata filePath', async () => {
    const rt = createPluginRuntime(fakeGateway(bundle([pyOnlyRule])), settings());
    const tsResult = await rt.capture({
      kind: 'code_change',
      sourceTool: 'claude-code',
      text: 'PY_ONLY_MARKER',
      metadata: { filePath: '/repo/src/app.ts' },
    });
    expect(tsResult.findings.map((f) => f.ruleId)).not.toContain('pulled/py-only-marker');

    const pyResult = await rt.capture({
      kind: 'code_change',
      sourceTool: 'claude-code',
      text: 'PY_ONLY_MARKER',
      metadata: { filePath: '/repo/src/app.py' },
    });
    expect(pyResult.findings.map((f) => f.ruleId)).toContain('pulled/py-only-marker');
    await rt.close();
  });

  it('runs scoped rules when no file context exists (prompt path)', async () => {
    const rt = createPluginRuntime(fakeGateway(bundle([pyOnlyRule])), settings());
    const result = await rt.processText('PY_ONLY_MARKER');
    expect(result.findings.map((f) => f.ruleId)).toContain('pulled/py-only-marker');
    await rt.close();
  });
});

describe('capture — appliesTo eventKind threading', () => {
  // Two rules scoped to tool_use: a keyword rule, which the runtime scans
  // in-process, and a pulled regex rule, which it scans on the isolated
  // worker. Between them they pin capture's `input.kind` reaching the engine
  // on both paths, plus an unscoped rule that must keep firing on every kind.
  const toolUseKeyword: Rule = {
    specVersion: 1,
    id: 'pulled/tool-use-keyword',
    name: 'tool_use keyword marker',
    category: 'custom',
    severity: 'medium',
    matcher: { type: 'keyword', keywords: ['TOOL_USE_MARKER'], caseSensitive: false },
    appliesTo: { eventKinds: ['tool_use'] },
    examples: ['TOOL_USE_MARKER'],
  };
  const toolUseRegex: Rule = {
    specVersion: 1,
    id: 'pulled/tool-use-regex',
    name: 'tool_use regex marker',
    category: 'custom',
    severity: 'medium',
    matcher: { type: 'regex', pattern: 'TOOL_RX_[0-9]{4}', flags: 'g' },
    appliesTo: { eventKinds: ['tool_use'] },
    examples: ['TOOL_RX_1234'],
  };
  const unscoped: Rule = {
    specVersion: 1,
    id: 'pulled/unscoped-marker',
    name: 'Unscoped marker',
    category: 'custom',
    severity: 'medium',
    matcher: { type: 'keyword', keywords: ['ANY_KIND_MARKER'], caseSensitive: false },
    examples: ['ANY_KIND_MARKER'],
  };
  const text = 'TOOL_USE_MARKER TOOL_RX_1234 ANY_KIND_MARKER';

  it('fires kind-scoped rules only on the kind they name', async () => {
    const rt = createPluginRuntime(
      fakeGateway(bundle([toolUseKeyword, toolUseRegex, unscoped])),
      settings(),
    );
    try {
      const toolUse = await rt.capture({ kind: 'tool_use', sourceTool: 'claude-code', text });
      expect(toolUse.findings.map((f) => f.ruleId).sort()).toEqual([
        'pulled/tool-use-keyword',
        'pulled/tool-use-regex',
        'pulled/unscoped-marker',
      ]);

      const response = await rt.capture({ kind: 'response', sourceTool: 'claude-code', text });
      expect(response.findings.map((f) => f.ruleId)).toEqual(['pulled/unscoped-marker']);

      // processText with no context is a scan outside the capture path.
      const bare = await rt.processText(text);
      expect(bare.findings.map((f) => f.ruleId)).toEqual(['pulled/unscoped-marker']);
    } finally {
      await rt.close();
    }
  });

  it('drops kind-scoped rules for a field captured with kindScopedRules: false', async () => {
    const gw = fakeGateway(bundle([toolUseKeyword, toolUseRegex, unscoped]));
    const rt = createPluginRuntime(gw, settings());
    try {
      const prose = await rt.capture(
        { kind: 'tool_use', sourceTool: 'claude-code', text },
        { kindScopedRules: false },
      );
      // The positive control: the unscoped rule still fires on the same text,
      // so the empty kind-scoped half is rule selection, not a scan that ran
      // nothing.
      expect(prose.findings.map((f) => f.ruleId)).toEqual(['pulled/unscoped-marker']);
      // Only selection changes: the event is still recorded as a tool_use.
      expect(gw.records.map((r) => r.event.kind)).toEqual(['tool_use']);

      // The same text with the option unset keeps full selection, the regex
      // rule included, so the option is what dropped them above.
      const command = await rt.capture({ kind: 'tool_use', sourceTool: 'claude-code', text });
      expect(command.findings.map((f) => f.ruleId).sort()).toEqual([
        'pulled/tool-use-keyword',
        'pulled/tool-use-regex',
        'pulled/unscoped-marker',
      ]);
    } finally {
      await rt.close();
    }
  });
});

describe('capture — at-rest finding_key', () => {
  it('is stable across two captures of the same rule/path/value (re-scan reconciliation)', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'aka-runtime-fk-'));
    try {
      const gw1 = fakeGateway(bundle());
      const rt1 = createPluginRuntime(gw1, settings(), { dataDir });
      await rt1.capture({
        kind: 'code_change',
        sourceTool: 'claude-code',
        text: 'deploy with SECRET_MARKER now',
        metadata: { filePath: '/repo/src/a.ts' },
      });
      await rt1.close();

      // A second scan (fresh runtime instance — a hook is short-lived — but the
      // SAME dataDir, so the same on-disk fingerprint key is read back).
      const gw2 = fakeGateway(bundle());
      const rt2 = createPluginRuntime(gw2, settings(), { dataDir });
      await rt2.capture({
        kind: 'code_change',
        sourceTool: 'claude-code',
        text: 'deploy with SECRET_MARKER now',
        metadata: { filePath: '/repo/src/a.ts' },
      });
      await rt2.close();

      const key1 = gw1.records[0]?.findings[0]?.findingKey;
      const key2 = gw2.records[0]?.findings[0]?.findingKey;
      expect(key1).toMatch(/^[0-9a-f]{64}$/);
      expect(key1).toBe(key2);
    } finally {
      rmSync(dataDir, { recursive: true, force: true });
    }
  });

  it('changes when the file path changes (same rule/value, different location)', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'aka-runtime-fk-'));
    try {
      const gw = fakeGateway(bundle());
      const rt = createPluginRuntime(gw, settings(), { dataDir });
      await rt.capture({
        kind: 'code_change',
        sourceTool: 'claude-code',
        text: 'deploy with SECRET_MARKER now',
        metadata: { filePath: '/repo/src/a.ts' },
      });
      await rt.capture({
        kind: 'code_change',
        sourceTool: 'claude-code',
        text: 'deploy with SECRET_MARKER now',
        metadata: { filePath: '/repo/src/b.ts' },
      });
      await rt.close();

      const keyA = gw.records[0]?.findings[0]?.findingKey;
      const keyB = gw.records[1]?.findings[0]?.findingKey;
      expect(keyA).toBeDefined();
      expect(keyA).not.toBe(keyB);
    } finally {
      rmSync(dataDir, { recursive: true, force: true });
    }
  });

  it('never attaches a finding_key to in-flight (prompt) findings', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: 'deploy with SECRET_MARKER now',
    });
    await rt.close();
    expect(gw.records[0]?.findings[0]?.findingKey).toBeUndefined();
  });

  it('falls back to the masked match when no fingerprint key is available (no dataDir)', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings()); // no dataDir → keyForLedger() is null
    await rt.capture({
      kind: 'code_change',
      sourceTool: 'claude-code',
      text: 'deploy with SECRET_MARKER now',
      metadata: { filePath: '/repo/src/a.ts' },
    });
    await rt.close();
    expect(gw.records[0]?.findings[0]?.findingKey).toMatch(/^[0-9a-f]{64}$/);
  });

  it('keys a padded secret like the clean one on the masked fallback (no dataDir)', async () => {
    // Five visible characters: the clean value masks to '***', and a padded
    // copy is six code units long, so a mask that counted the padding would
    // reveal its first and last characters and key the finding differently.
    const shortRule: Rule = {
      specVersion: 1,
      id: 'pulled/short-token',
      name: 'Pulled short token',
      category: 'secret',
      severity: 'critical',
      matcher: { type: 'keyword', keywords: ['QZXJV'], caseSensitive: true },
      examples: ['QZXJV'],
    };
    const gw = fakeGateway(bundle([shortRule]));
    const rt = createPluginRuntime(gw, settings()); // no dataDir → keyForLedger() is null
    await rt.capture({
      kind: 'code_change',
      sourceTool: 'claude-code',
      text: 'deploy with QZXJV now',
      metadata: { filePath: '/repo/src/a.ts' },
    });
    await rt.capture({
      kind: 'code_change',
      sourceTool: 'claude-code',
      text: 'deploy with QZ\u200BXJV now',
      metadata: { filePath: '/repo/src/a.ts' },
    });
    await rt.close();

    const clean = gw.records[0]?.findings.find((f) => f.ruleId === shortRule.id);
    const padded = gw.records[1]?.findings.find((f) => f.ruleId === shortRule.id);
    expect(clean?.findingKey).toMatch(/^[0-9a-f]{64}$/);
    expect(padded?.findingKey).toBe(clean?.findingKey);
  });

  it('gives two distinct secrets in the same file two distinct finding_keys', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture({
      kind: 'code_change',
      sourceTool: 'claude-code',
      text: 'SECRET_MARKER and PII_MARKER both here',
      metadata: { filePath: '/repo/src/a.ts' },
    });
    await rt.close();

    const keys = gw.records[0]?.findings.map((f) => f.findingKey) ?? [];
    expect(keys).toHaveLength(2);
    expect(new Set(keys).size).toBe(2);
  });
});

describe('capture() — CaptureResult.findingKeys (scanner re-scan resolver hook)', () => {
  it('echoes the at-rest finding_keys produced onto the returned decision', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    const result = await rt.capture({
      kind: 'code_change',
      sourceTool: 'claude-code',
      text: 'SECRET_MARKER and PII_MARKER both here',
      metadata: { filePath: '/repo/src/a.ts' },
    });
    await rt.close();

    const recordedKeys = gw.records[0]?.findings.map((f) => f.findingKey) ?? [];
    expect(result.findingKeys).toHaveLength(2);
    expect(result.findingKeys).toEqual(recordedKeys);
  });

  it('leaves findingKeys unset for in-flight (prompt) captures — nothing to correlate against', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    const result = await rt.capture(
      { kind: 'prompt', sourceTool: 'claude-code', text: 'deploy with SECRET_MARKER now' },
      { persist: 'always' },
    );
    await rt.close();
    expect(result.findingKeys).toBeUndefined();
  });

  it('leaves findingKeys unset when the with-findings short-circuit returns before persisting', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    const result = await rt.capture(
      {
        kind: 'code_change',
        sourceTool: 'claude-code',
        text: 'nothing sensitive here',
        metadata: { filePath: '/repo/src/a.ts' },
      },
      { persist: 'with-findings' },
    );
    await rt.close();
    expect(result.findingKeys).toBeUndefined();
    expect(gw.records).toHaveLength(0);
  });
});

// The fixtures both `rewritable` suites below drive. Shared rather than copied
// so the processText suite cannot quietly diverge from the capture suite it
// claims parity with: a policy or marker changed here moves both at once.
function redactBundle(): PolicyBundle {
  const b = bundle();
  b.policies = [
    {
      id: randomUUID(),
      scope: 'global',
      target: { ruleId: 'test/secret-marker' },
      action: 'redact',
      enabled: true,
    },
  ];
  return b;
}

// A capture whose worst action and whose lost redact DIFFER: the Block comes
// from the secret marker's own policy, never from the fallback.
function mixedBundle(): PolicyBundle {
  const b = bundle();
  b.policies = [
    {
      id: randomUUID(),
      scope: 'global',
      target: { ruleId: 'test/secret-marker' },
      action: 'block',
      enabled: true,
    },
    {
      id: randomUUID(),
      scope: 'global',
      target: { ruleId: 'test/pii-marker' },
      action: 'redact',
      enabled: true,
    },
  ];
  return b;
}

const MIXED = 'SECRET_MARKER and PII_MARKER together';

const settingsWith = (fallback: 'monitor' | 'warn' | 'block'): WorkspaceSettings => ({
  ...settings('redact'),
  redactFallback: fallback,
});

// A redact the caller cannot carry out (CaptureOptions.rewritable: false).
//
// Antigravity's PreToolUse has no `updatedInput` at all, and Codex and Claude
// Code decline to mask a field that EXECUTES, so on those fields a `redact`
// policy has to become something else. Which action it becomes is
// `settings.redactFallback`, and the point of resolving it inside the runtime
// is that ONE resolution feeds the decision, the persisted finding and the
// blocked-detections ledger — so the audit trail cannot claim a masking that
// never happened.
describe('a redact the caller cannot carry out', () => {
  it('still redacts in place when the caller CAN rewrite (the control)', async () => {
    // Without this the cases below would pass on a runtime that had simply
    // stopped redacting anything.
    const gateway = fakeGateway(redactBundle());
    const runtime = createPluginRuntime(gateway, settingsWith('warn'));
    const out = await runtime.capture({
      kind: 'tool_use',
      sourceTool: 'claude-code',
      text: 'here is SECRET_MARKER',
    });
    expect(out.action).toBe('redact');
    expect(out.text).not.toContain('SECRET_MARKER');
    await runtime.close();
  });

  it.each([
    ['warn', 'warn'],
    ['monitor', 'log'],
    ['block', 'block'],
  ] as const)('degrades to the configured fallback: %s', async (fallback, expected) => {
    const gateway = fakeGateway(redactBundle());
    const runtime = createPluginRuntime(gateway, settingsWith(fallback));
    const out = await runtime.capture(
      { kind: 'tool_use', sourceTool: 'claude-code', text: 'here is SECRET_MARKER' },
      { rewritable: false },
    );
    expect(out.action).toBe(expected);
    await runtime.close();
  });

  it('takes the ORGANIZATION’s fallback when it is stronger than the device’s', async () => {
    // An attached machine's bundle can carry the organization's answer. It
    // merges raise-only against the device's own setting, so this warn becomes
    // a block.
    const b = redactBundle();
    b.redactFallback = 'block';
    const runtime = createPluginRuntime(fakeGateway(b), settingsWith('warn'));
    const out = await runtime.capture(
      { kind: 'tool_use', sourceTool: 'claude-code', text: 'here is SECRET_MARKER' },
      { rewritable: false },
    );
    expect(out.action).toBe('block');
    await runtime.close();
  });

  it('IGNORES a weaker organizational fallback — raise-only, never a relaxation', async () => {
    // The direction that matters, and the reason this is a merge rather than an
    // override: anything able to write the policy cache could otherwise turn a
    // device's Block into a Monitor and let the value through on a field that
    // cannot be masked.
    const b = redactBundle();
    b.redactFallback = 'monitor';
    const runtime = createPluginRuntime(fakeGateway(b), settingsWith('block'));
    const out = await runtime.capture(
      { kind: 'tool_use', sourceTool: 'claude-code', text: 'here is SECRET_MARKER' },
      { rewritable: false },
    );
    expect(out.action).toBe('block');
    await runtime.close();
  });

  it('leaves the device’s setting in force when the bundle carries none', async () => {
    // The control for both cases above: absent must change nothing, or a
    // standalone machine would be quietly re-decided by a field nobody set.
    const runtime = createPluginRuntime(fakeGateway(redactBundle()), settingsWith('block'));
    const out = await runtime.capture(
      { kind: 'tool_use', sourceTool: 'claude-code', text: 'here is SECRET_MARKER' },
      { rewritable: false },
    );
    expect(out.action).toBe('block');
    await runtime.close();
  });

  // `redactFallback` is the first field an ADMINISTRATOR and the control plane
  // can both decide — the only member of both `ManagedSettingKey` and
  // `PolicyBundle`. The two cases above drive settings-vs-bundle; this pair
  // drives managed-pin-vs-bundle, which is the direction the field created and
  // the one nothing asserted. Driven through the REAL `overlayManagedSettings`
  // rather than a hand-written settings object, so it is the actual chain a
  // managed machine takes: pin -> overlay -> `settings.redactFallback` -> merge.
  const managedPin = (fallback: 'monitor' | 'warn' | 'block'): WorkspaceSettings =>
    overlayManagedSettings(settingsWith('monitor'), {
      specVersion: MANAGED_SETTINGS_SPEC_VERSION,
      values: { redactFallback: fallback },
      lockedFields: ['redactFallback'],
    });

  it('raises an administrator’s LOCKED pin when the organization is stricter', async () => {
    // The operator-visible consequence, on the record as a decision rather than
    // discovered in the field: a lock says which fields the USER may not
    // change, and the control plane is not the user. Both belong to the same
    // organization and the merge only tightens, so the pin is a floor the
    // deployment may raise — never a ceiling it may lower.
    const b = redactBundle();
    b.redactFallback = 'block';
    const settings = managedPin('warn');

    // The pin LANDED, asserted before the merge consumes it — and this line is
    // the whole of this case's coverage of the overlay.
    //
    // The merge is a max, so wherever the BUNDLE wins it returns the same action
    // whether the pin arrived or `managedPin`'s `monitor` base did: max(warn,
    // block) and max(monitor, block) are both `block`. Nothing downstream of
    // `overlayManagedSettings` can see that it ran, so without this the case is
    // outcome-identical to the settings-vs-bundle case above and its name would
    // promise evidence it does not hold.
    //
    // Picking different values does not rescue it. Raise-only means a pin is
    // observable through `out.action` only where the PIN wins — which is the
    // sibling below, and is why that one is where the overlay mutation lands.
    expect(settings.redactFallback).toBe('warn');

    const runtime = createPluginRuntime(fakeGateway(b), settings);

    const out = await runtime.capture(
      { kind: 'tool_use', sourceTool: 'claude-code', text: 'here is SECRET_MARKER' },
      { rewritable: false },
    );

    expect(out.action).toBe('block');
    await runtime.close();
  });

  it('holds an administrator’s pin against a WEAKER organizational fallback', async () => {
    // The other direction, and the control on the case above: raise-only has to
    // protect the administrator too, or a bundle could undo the pin that a lock
    // exists to defend. Without this, an implementation that simply preferred
    // the bundle would satisfy the case above.
    const b = redactBundle();
    b.redactFallback = 'monitor';
    const runtime = createPluginRuntime(fakeGateway(b), managedPin('block'));

    const out = await runtime.capture(
      { kind: 'tool_use', sourceTool: 'claude-code', text: 'here is SECRET_MARKER' },
      { rewritable: false },
    );

    expect(out.action).toBe('block');
    await runtime.close();
  });

  it('records the action that ACTUALLY applied, not the policy it came from', async () => {
    // The load-bearing one. Recording 'redact' here would describe a masking
    // that did not happen while the raw value went through — the same class of
    // untruth as an escalated deny recorded as a redact, in the other
    // direction.
    const gateway = fakeGateway(redactBundle());
    const runtime = createPluginRuntime(gateway, settingsWith('warn'));
    await runtime.capture(
      { kind: 'tool_use', sourceTool: 'claude-code', text: 'here is SECRET_MARKER' },
      { rewritable: false },
    );
    const [record] = gateway.records;
    expect(record?.findings.map((f) => f.actionTaken)).toEqual(['warn']);
    await runtime.close();
  });

  it('leaves the value unmasked at rest when the fallback is below redact', async () => {
    // The at-rest mask reads the same resolution, so a degraded finding is
    // stored as it was seen. That is the honest record of a capture nothing
    // stripped — and the reason the fallback is a deliberate choice rather
    // than a default nobody looked at.
    const gateway = fakeGateway(redactBundle());
    const runtime = createPluginRuntime(gateway, settingsWith('warn'));
    await runtime.capture(
      { kind: 'tool_use', sourceTool: 'claude-code', text: 'here is SECRET_MARKER' },
      { rewritable: false },
    );
    expect(gateway.records[0]?.event.content).toContain('SECRET_MARKER');
    await runtime.close();
  });

  it('masks at rest when the fallback RAISES to block', async () => {
    // block outranks redact, so the same capture is stored masked — the
    // fallback moves both halves together.
    //
    // The at-rest assertion alone cannot carry this case: an UNdegraded redact
    // masks at rest too, so it holds whether or not the fallback applied. What
    // separates them is the recorded action, so both are asserted here.
    const gateway = fakeGateway(redactBundle());
    const runtime = createPluginRuntime(gateway, settingsWith('block'));
    await runtime.capture(
      { kind: 'tool_use', sourceTool: 'claude-code', text: 'here is SECRET_MARKER' },
      { rewritable: false },
    );
    expect(gateway.records[0]?.event.content).not.toContain('SECRET_MARKER');
    expect(gateway.records[0]?.findings.map((f) => f.actionTaken)).toEqual(['block']);
    await runtime.close();
  });

  // `redactDegradedTo` is the ACTION the lost redact became, and the only thing
  // that can tell that from "the capture's worst action" is a capture where the
  // two DIFFER. Every other case in the tree is single-finding, where the fold
  // and the worst action coincide and `redactDegradedTo === action` holds
  // whichever way it is computed; the host suites that assert a mismatch build
  // their `CaptureResult` by hand and never reach `decide()`.
  //
  // So this pair is the whole guard on the producing layer. Replacing the fold
  // with the capture's `worst` — the boolean semantics this field replaced —
  // leaves the other 633 cases green and fails only the first of these.
  it('names what the LOST redact became, not what the capture did', async () => {
    // A deny that reports `redactDegradedTo: 'block'` explains itself by naming
    // a fallback the workspace never set — here the workspace set `warn`, and
    // the deny came from the other finding's own Block policy.
    const gateway = fakeGateway(mixedBundle());
    const runtime = createPluginRuntime(gateway, settingsWith('warn'));

    const out = await runtime.capture(
      { kind: 'tool_use', sourceTool: 'claude-code', text: MIXED },
      { rewritable: false },
    );

    expect(out.action).toBe('block');
    expect(out.redactDegradedTo).toBe('warn');
    await runtime.close();
  });

  it('still reports the fallback when it happens to equal the capture action', async () => {
    // The positive control on the case above: without it, a runtime that had
    // stopped producing the field at all would satisfy a lone `not.toBe`.
    // Here the fold and the worst action genuinely coincide, so this one is
    // expected to read the same either way — it proves the field is emitted.
    const gateway = fakeGateway(mixedBundle());
    const runtime = createPluginRuntime(gateway, settingsWith('block'));

    const out = await runtime.capture(
      { kind: 'tool_use', sourceTool: 'claude-code', text: MIXED },
      { rewritable: false },
    );

    expect(out.action).toBe('block');
    expect(out.redactDegradedTo).toBe('block');
    await runtime.close();
  });
});

// The same flag, on the path that writes nothing.
//
// `capture` resolves the action and then persists a row; `processText` resolves
// it and returns. A caller that inspects a field it cannot rewrite while
// keeping its own audit trail reaches the degrade only through here, and before
// this option it could not reach it at all: it received the undegraded `redact`
// and had to apply `redactFallback` itself — a second implementation of the one
// enforcement rule, which is exactly what resolving it inside the runtime
// exists to prevent.
//
// Note what the caller can read back on this path. `actionTaken` lives on the
// PERSISTED finding rows, which this path never builds, so `action` and
// `redactDegradedTo` are the whole record of what happened — which is why the
// pair at the bottom matters more here than it does on capture.
describe('processText carries the rewritable flag', () => {
  it('redacts in place when the option is OMITTED (the neutral-plumbing control)', async () => {
    // The whole claim that this option changes nothing for the callers that
    // already exist. The three `surfaced-redact` sites pass no options; a
    // default of false here would silently degrade every one of them.
    const runtime = createPluginRuntime(fakeGateway(redactBundle()), settingsWith('warn'));
    const out = await runtime.processText('here is SECRET_MARKER');
    expect(out.action).toBe('redact');
    expect(out.text).not.toContain('SECRET_MARKER');
    await runtime.close();
  });

  it.each([
    ['warn', 'warn'],
    ['monitor', 'log'],
    ['block', 'block'],
  ] as const)('degrades to the configured fallback: %s', async (fallback, expected) => {
    // Parity with capture's arms, through the same fixtures: the resolution
    // belongs to the runtime, so which entry point reached it must not matter.
    const runtime = createPluginRuntime(fakeGateway(redactBundle()), settingsWith(fallback));
    const out = await runtime.processText('here is SECRET_MARKER', undefined, {
      rewritable: false,
    });
    expect(out.action).toBe(expected);
    await runtime.close();
  });

  it('returns the value UNMASKED when the fallback lands below redact', async () => {
    // The honest half of a degrade: nothing was stripped, so the text handed
    // back is the text that came in. A caller that forwarded `out.text`
    // believing it masked would ship the raw value while its own log said warn.
    const runtime = createPluginRuntime(fakeGateway(redactBundle()), settingsWith('warn'));
    const out = await runtime.processText('here is SECRET_MARKER', undefined, {
      rewritable: false,
    });
    expect(out.text).toContain('SECRET_MARKER');
    await runtime.close();
  });

  it('resolves per CALL, not per runtime', async () => {
    // The mutation this seam invites: `redactFallback` is a closure variable on
    // the runtime, so parking `rewritable` beside it reads as a simplification
    // and passes every case above. Two calls on ONE runtime, either order, is
    // what separates a forwarded argument from a hoisted one.
    const runtime = createPluginRuntime(fakeGateway(redactBundle()), settingsWith('block'));
    const degraded = await runtime.processText('here is SECRET_MARKER', undefined, {
      rewritable: false,
    });
    const rewritten = await runtime.processText('here is SECRET_MARKER');
    expect(degraded.action).toBe('block');
    expect(rewritten.action).toBe('redact');
    await runtime.close();
  });

  it('names what the LOST redact became, not what the call did', async () => {
    // The field that tells "policy said warn" from "policy said redact and I
    // could not carry it out". Here the deny comes from the secret marker's own
    // Block policy while the workspace set warn, so the two genuinely differ
    // and only a fold over the degraded findings answers.
    const runtime = createPluginRuntime(fakeGateway(mixedBundle()), settingsWith('warn'));
    const out = await runtime.processText(MIXED, undefined, { rewritable: false });
    expect(out.action).toBe('block');
    expect(out.redactDegradedTo).toBe('warn');
    await runtime.close();
  });

  it('leaves redactDegradedTo ABSENT when the caller can rewrite', async () => {
    // The control on the case above: a runtime that stamped the field
    // unconditionally would satisfy it while telling every ordinary caller that
    // a redact it actually carried out was really a degrade.
    const runtime = createPluginRuntime(fakeGateway(mixedBundle()), settingsWith('warn'));
    const out = await runtime.processText(MIXED);
    expect(out.action).toBe('block');
    expect(out.redactDegradedTo).toBeUndefined();
    await runtime.close();
  });
});

describe('capture — where each finding sits', () => {
  const TEXT = ['first line', 'second line', 'deploy with SECRET_MARKER now', 'last line'].join(
    '\n',
  );

  type CaptureArg = Parameters<ReturnType<typeof createPluginRuntime>['capture']>[0];

  async function recordedLocation(input: Partial<CaptureArg>) {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.capture({ kind: 'code_change', sourceTool: 'claude-code', text: TEXT, ...input });
    await rt.close();
    const location = gw.records[0]?.findings[0]?.location;
    if (location === undefined) throw new Error('expected a recorded location');
    return location;
  }

  it('records the line, the column and a masked excerpt of the matched line', async () => {
    const location = await recordedLocation({});
    expect(location.line).toBe(3);
    expect(location.col).toBe('deploy with '.length + 1);
    // A secret is a value: its line alone, with the value redacted.
    expect(location.context?.lines).toEqual(['deploy with [REDACTED:SECRET] now']);
    expect(location.context?.match).toBeNull();
    expect(() => assertRawFree(JSON.stringify(location), ['SECRET_MARKER'])).not.toThrow();
  });

  it('counts the line within a fragment unless the capture says it is a whole file', async () => {
    expect((await recordedLocation({})).context?.basis).toBe('excerpt');
    expect((await recordedLocation({ lineBasis: 'file' })).context?.basis).toBe('file');
    expect(
      (await recordedLocation({ metadata: { filePath: '/repo/a.ts', wholeFile: true } })).context
        ?.basis,
    ).toBe('file');
  });

  it('redacts matched code in the excerpt when its policy redacts it at rest', async () => {
    const TEXT_CODE = 'a();\nelement.innerHTML = userInput;\nb();';
    async function excerptUnder(action: 'redact' | 'log') {
      const b = bundle();
      b.policies = [
        {
          id: randomUUID(),
          scope: 'global',
          target: { ruleId: 'code-flaws/xss-inner-html' },
          action,
          enabled: true,
        },
      ];
      const gw = fakeGateway(b);
      const rt = createPluginRuntime(gw, settings());
      await rt.capture({ kind: 'code_change', sourceTool: 'claude-code', text: TEXT_CODE });
      await rt.close();
      const finding = gw.records[0]?.findings.find((f) => f.ruleId === 'code-flaws/xss-inner-html');
      return finding?.location?.context?.lines.join('\n') ?? '';
    }
    // Control: logged, the matched code stays readable.
    expect(await excerptUnder('log')).toContain('innerHTML =');
    const redacted = await excerptUnder('redact');
    expect(redacted).toContain('[REDACTED:CODE_FLAW]');
    expect(redacted).not.toContain('innerHTML =');
  });
});

// captureDeferred is `capture` in two steps: the decision first, the write only
// when the caller records it. A caller that declines the outcome writes nothing.
describe('createPluginRuntime — captureDeferred', () => {
  const INPUT = {
    kind: 'prompt' as const,
    sourceTool: 'claude-code' as const,
    text: 'deploy with SECRET_MARKER now',
  };

  it('decides without writing, and writes the same record capture would on record()', async () => {
    const eager = fakeGateway(bundle());
    const eagerRt = createPluginRuntime(eager, settings());
    const decided = await eagerRt.capture(INPUT);
    await eagerRt.close();

    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    const deferred = await rt.captureDeferred(INPUT);
    expect(deferred.result).toEqual(decided);
    expect(gw.records).toHaveLength(0);

    await deferred.record();
    await deferred.record();
    await rt.close();

    expect(gw.records).toHaveLength(1);
    const [got] = gw.records;
    const [want] = eager.records;
    expect(got?.findings.map((f) => f.ruleId)).toEqual(want?.findings.map((f) => f.ruleId));
    expect(got?.event.content).toBe(want?.event.content);
  });

  it('writes nothing when the caller never records', async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    await rt.captureDeferred(INPUT);
    await rt.close();
    expect(gw.records).toHaveLength(0);
  });

  it("keeps persist: 'with-findings' on record(): a clean text writes nothing", async () => {
    const gw = fakeGateway(bundle());
    const rt = createPluginRuntime(gw, settings());
    const deferred = await rt.captureDeferred(
      { ...INPUT, text: 'nothing to see here' },
      { persist: 'with-findings' },
    );
    await deferred.record();
    await rt.close();
    expect(gw.records).toHaveLength(0);
  });
});

// enforcedIn answers "is anything enforced here" and touches nothing.
describe('createPluginRuntime — enforcedIn', () => {
  const blockSecrets: PolicyBundle['policies'] = [
    {
      id: randomUUID(),
      scope: 'global',
      target: { category: 'secret' },
      action: 'block',
      enabled: true,
    },
  ];

  it('lists the detections whose policy blocks or redacts, and writes nothing', async () => {
    const gw = fakeGateway({ ...bundle(), policies: blockSecrets });
    let consumed = 0;
    gw.consumeException = () => {
      consumed += 1;
      return Promise.resolve(true);
    };
    let ledger = 0;
    gw.recordBlockedDetection = () => {
      ledger += 1;
      return Promise.resolve();
    };
    const rt = createPluginRuntime(gw, settings());

    const found = await rt.enforcedIn('SECRET_MARKER and PII_MARKER');
    await rt.close();

    expect(found.map((f) => f.ruleId)).toEqual(['test/secret-marker']);
    expect(gw.records).toHaveLength(0);
    expect(consumed).toBe(0);
    expect(ledger).toBe(0);
  });

  it('finds nothing in text whose detections are only warned or logged', async () => {
    const rt = createPluginRuntime(fakeGateway(bundle()), settings());
    expect(await rt.enforcedIn('contact PII_MARKER please')).toEqual([]);
    await rt.close();
  });
});

// secretsIn lists the secret-category detections in a text and touches nothing.
describe('createPluginRuntime — secretsIn', () => {
  it('lists only secrets, with the variable each is assigned to, and writes nothing', async () => {
    const gw = fakeGateway(bundle());
    let consumed = 0;
    gw.consumeException = () => {
      consumed += 1;
      return Promise.resolve(true);
    };
    let ledger = 0;
    gw.recordBlockedDetection = () => {
      ledger += 1;
      return Promise.resolve();
    };
    const rt = createPluginRuntime(gw, settings());

    const found = await rt.secretsIn('API_TOKEN=SECRET_MARKER\ncontact PII_MARKER\n');
    await rt.close();

    expect(found.map((f) => [f.ruleId, f.variableName])).toContainEqual([
      'test/secret-marker',
      'API_TOKEN',
    ]);
    expect(found.every((f) => f.category === 'secret')).toBe(true);
    expect(found.some((f) => f.ruleId === 'test/pii-marker')).toBe(false);
    expect(gw.records).toHaveLength(0);
    expect(consumed).toBe(0);
    expect(ledger).toBe(0);
  });

  it('finds nothing in text without a secret', async () => {
    const rt = createPluginRuntime(fakeGateway(bundle()), settings());
    expect(await rt.secretsIn('contact PII_MARKER please')).toEqual([]);
    await rt.close();
  });
});

// A provider-token rule (the `secrets/` pack prefix) and a non-provider rule
// with the same matcher, so the scope of the lowering is visible. Values are
// assembled at runtime so no literal in this file looks like a credential.
registerRulePack('fabricated-test-pack', [
  {
    specVersion: 1,
    id: 'secrets/fabricated-test-token',
    name: 'Fabricated test token',
    category: 'secret',
    severity: 'critical',
    matcher: { type: 'regex', pattern: '\\bfbt_[A-Za-z0-9]{16}\\b', flags: 'g' },
    examples: ['fbt_Q7vLm2Xk9Pz4Rt8W'],
  },
]);
const FABRICATED_TOKEN = ['fbt_', 'abcdefgh', 'ijklmnop'].join('');
const ISSUED_LIKE_TOKEN = ['fbt_', 'Q7vLm2Xk', '9Pz4Rt8W'].join('');

describe('createPluginRuntime — a block on a fabricated provider token', () => {
  const blockSecrets = (): PolicyBundle => ({
    ...bundle(),
    policies: [
      {
        id: randomUUID(),
        scope: 'global',
        target: { category: 'secret' },
        action: 'block',
        enabled: true,
      },
    ],
  });

  it('warns instead of blocking when the value is a run of consecutive characters', async () => {
    const rt = createPluginRuntime(fakeGateway(blockSecrets()), settings());
    const result = await rt.processText(`token ${FABRICATED_TOKEN} here`);
    expect(result.action).toBe('warn');
    expect(result.findings.map((f) => f.ruleId)).toContain('secrets/fabricated-test-token');
    expect(await rt.enforcedIn(`token ${FABRICATED_TOKEN} here`)).toEqual([]);
    await rt.close();
  });

  it('still blocks an issued-looking value under the same rule', async () => {
    const rt = createPluginRuntime(fakeGateway(blockSecrets()), settings());
    const result = await rt.processText(`token ${ISSUED_LIKE_TOKEN} here`);
    expect(result.action).toBe('block');
    expect(result.text).toBeNull();
    await rt.close();
  });

  it('still blocks a fabricated value next to an issued one', async () => {
    const rt = createPluginRuntime(fakeGateway(blockSecrets()), settings());
    const result = await rt.processText(`${FABRICATED_TOKEN} and ${ISSUED_LIKE_TOKEN}`);
    expect(result.action).toBe('block');
    await rt.close();
  });

  it('keeps a rule the runtime was told to block at block', async () => {
    const rt = createPluginRuntime(fakeGateway(bundle()), settings(), {
      blockRules: new Set(['secrets/fabricated-test-token']),
    });
    const result = await rt.processText(`token ${FABRICATED_TOKEN} here`);
    expect(result.action).toBe('block');
    await rt.close();
  });

  it('does not lower a block outside the provider-token pack', async () => {
    const rt = createPluginRuntime(fakeGateway(blockSecrets()), settings());
    const result = await rt.processText('deploy with SECRET_MARKER now');
    expect(result.action).toBe('block');
    await rt.close();
  });
});
