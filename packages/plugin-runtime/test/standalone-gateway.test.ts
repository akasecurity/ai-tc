import { randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { DB_FILENAME, openLocalDatabase } from '@akasecurity/persistence';
import {
  createPluginRuntime,
  hasLocalStoreMaintenance,
  loadOrCreateFingerprintKey,
} from '@akasecurity/plugin-sdk';
import type {
  DetectedFinding,
  IngestEvent,
  InstalledPackInput,
  WebCaptureStatus,
  WorkspaceSettings,
} from '@akasecurity/schema';
import { DEFAULT_ACTIONS, toCaptureStatusAttributes } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { StandaloneDataGateway } from '../src/standalone-gateway.ts';
import { migratedStore } from './helpers/store-templates.ts';

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'aka-standalone-'));
  // Schema by file copy: identical every test, and migrating it per test is
  // what put suites of this shape over the Windows hook ceiling.
  migratedStore.seed(dir);
});

afterEach(() => {
  removeTree(dir);
});

function event(overrides: Partial<IngestEvent> = {}): IngestEvent {
  return {
    id: randomUUID(),
    sourceTool: 'claude-code',
    kind: 'prompt',
    occurredAt: new Date().toISOString(),
    contentHash: 'hash',
    content: 'redacted content',
    ...overrides,
  };
}

function finding(eventId: string, overrides: Partial<DetectedFinding> = {}): DetectedFinding {
  return {
    id: randomUUID(),
    eventId,
    ruleId: 'secrets/aws-access-key',
    category: 'secret',
    severity: 'critical',
    span: { start: 0, end: 4 },
    maskedMatch: 'AKIA…MPLE',
    actionTaken: 'block',
    confidence: 0.9,
    ...overrides,
  };
}

describe('StandaloneDataGateway', () => {
  it('satisfies the local-store maintenance capability at runtime', async () => {
    // Where the two halves of the capability actually meet. The `implements
    // DataGateway, LocalStoreMaintenance` clause makes a rename on the class a
    // compile error, and the predicate's `Partial<LocalStoreMaintenance>`
    // candidate makes a rename on the interface break its own property reads —
    // but every other case for this predicate is driven with a hand-built
    // object, so nothing else asserts that the SHIPPED gateway qualifies.
    //
    // It is the gateway failing this that would be silent: SessionStart gates
    // the retention sweep, the warn-era cap and the project-file walk on the
    // predicate, and all three are swallowed by design, so a gateway that
    // stopped qualifying would skip them with nothing printed anywhere.
    const gw = new StandaloneDataGateway(dir);
    expect(hasLocalStoreMaintenance(gw)).toBe(true);
    await gw.close();
  });

  it('records a capture and reads it back', async () => {
    const gw = new StandaloneDataGateway(dir);
    const ev = event();
    await gw.recordCapture({ event: ev, findings: [finding(ev.id)] });

    const findings = await gw.recentFindings();
    expect(findings).toHaveLength(1);
    expect(findings[0]?.maskedMatch).toBe('AKIA…MPLE');
    expect(findings[0]?.occurredAt).toBe(ev.occurredAt);
    await gw.close();
  });

  it('stores the record scope key on the capture row, and none when the record carries none', async () => {
    // The key rides the record beside the event. This is the hop where a
    // gateway could drop it on the way to the writer, and nothing else in
    // standalone mode would notice.
    const gw = new StandaloneDataGateway(dir);
    await gw.recordCapture({
      event: event({ contentHash: 'hash-keyed' }),
      findings: [],
      scopeKey: 'github.com/acme/widgets',
    });
    await gw.recordCapture({ event: event({ contentHash: 'hash-unkeyed' }), findings: [] });
    await gw.close();

    const raw = new DatabaseSync(join(dir, DB_FILENAME));
    const rows = raw
      .prepare(
        "SELECT content_hash, scope_key FROM audit_events WHERE event_type = 'prompt' ORDER BY content_hash",
      )
      .all() as { content_hash: string; scope_key: string | null }[];
    raw.close();
    expect(rows).toEqual([
      { content_hash: 'hash-keyed', scope_key: 'github.com/acme/widgets' },
      { content_hash: 'hash-unkeyed', scope_key: null },
    ]);
  });

  it('synthesizes a local policy bundle from the seeded policies (empty store → bundled fallback)', async () => {
    const gw = new StandaloneDataGateway(dir);
    const bundle = await gw.getPolicyBundle();
    expect(bundle.version).toBe('local');
    // No installed packs at all (nothing seeded): the snapshot is not
    // authoritative, so rules stays empty WITHOUT rulesComplete — the runtime
    // falls back to its compiled-in bundled packs.
    expect(bundle.rules).toEqual([]);
    expect(bundle.rulesComplete).toBeUndefined();
    expect(bundle.ruleVersions).toBeUndefined();
    // One seeded policy per default category.
    const categories = bundle.policies
      .map((p) => ('category' in p.target ? p.target.category : null))
      .filter(Boolean);
    // Derived from DEFAULT_ACTIONS so a new category extends the seed without
    // a hand-maintained duplicate here.
    expect(new Set(categories)).toEqual(new Set(Object.keys(DEFAULT_ACTIONS)));
    await gw.close();
  });

  it('serves the installed snapshot as the COMPLETE ruleset once packs are recorded', async () => {
    const gw = new StandaloneDataGateway(dir, [
      {
        namespace: 'aka',
        packId: 'secrets',
        version: '2.0.0',
        name: 'Secrets',
        rules: [
          {
            specVersion: 1,
            id: 'secrets/aws',
            name: 'aws',
            category: 'secret',
            severity: 'high',
            matcher: { type: 'regex', pattern: 'x', flags: 'g' },
          },
        ],
      },
    ]);
    const bundle = await gw.getPolicyBundle();
    expect(bundle.rulesComplete).toBe(true);
    expect(bundle.rules?.map((r) => r.id)).toEqual(['secrets/aws']);
    // The installed pack's real version, not the rule file format constant.
    expect(bundle.ruleVersions).toEqual({ 'secrets/aws': '2.0.0' });
    await gw.close();
  });

  it('respects a fully-disabled inventory (complete empty ruleset, not a fallback)', async () => {
    const gw = new StandaloneDataGateway(dir, [
      {
        namespace: 'aka',
        packId: 'secrets',
        version: '2.0.0',
        name: 'Secrets',
        rules: [
          {
            specVersion: 1,
            id: 'secrets/aws',
            name: 'aws',
            category: 'secret',
            severity: 'high',
            matcher: { type: 'regex', pattern: 'x', flags: 'g' },
          },
        ],
      },
    ]);
    // The user turns the only pack off.
    const raw = new DatabaseSync(join(dir, DB_FILENAME));
    raw.exec('UPDATE installed_packs SET enabled = 0');
    raw.close();

    const bundle = await gw.getPolicyBundle();
    // Disabled-by-choice is authoritative: complete + empty, NOT bundled fallback.
    expect(bundle.rulesComplete).toBe(true);
    expect(bundle.rules).toEqual([]);
    await gw.close();
  });

  it('falls back to bundled packs when every enabled rule is invalid (corrupt snapshot)', async () => {
    const gw = new StandaloneDataGateway(dir);
    const raw = new DatabaseSync(join(dir, DB_FILENAME));
    raw
      .prepare(
        `INSERT INTO installed_packs (id, namespace, pack_id, version, name, rules_json, enabled, created_at, updated_at)
         VALUES ('c', 'aka', 'corrupt', '1.0.0', 'Corrupt', '[{"nope":true}]', 1, 0, 0)`,
      )
      .run();
    raw.close();

    const bundle = await gw.getPolicyBundle();
    // Packs exist and are enabled, but no rule parses: the snapshot is
    // unusable — fail open to the runtime's bundled packs.
    expect(bundle.rulesComplete).toBeUndefined();
    expect(bundle.rules).toEqual([]);
    await gw.close();
  });

  it('falls back to bundled packs on JSON-level corruption (malformed / non-array rules_json)', async () => {
    // Nastier than a bad rule object: the whole rules_json fails to parse. The
    // display-tolerant reads render this as "0 rules"; the SCAN path must not —
    // an authoritative empty ruleset here would silently disable all detection.
    const gw = new StandaloneDataGateway(dir);
    const raw = new DatabaseSync(join(dir, DB_FILENAME));
    raw
      .prepare(
        `INSERT INTO installed_packs (id, namespace, pack_id, version, name, rules_json, enabled, created_at, updated_at)
         VALUES ('t', 'aka', 'truncated', '1.0.0', 'Truncated', '[{"id":', 1, 0, 0)`,
      )
      .run();
    raw.close();

    const bundle = await gw.getPolicyBundle();
    expect(bundle.rulesComplete).toBeUndefined(); // not authoritative → bundled fallback
    expect(bundle.rules).toEqual([]);
    await gw.close();
  });

  it('falls back to bundled packs when an ENABLED pack contributes zero rules (empty-but-enabled)', async () => {
    // rules_json = '[]' on an enabled pack: 0 rules, 0 invalid. This is NOT a
    // legitimate "detect nothing" (that is expressed by DISABLING packs) — an
    // enabled pack that produces nothing is untrustworthy, so it must fall back
    // to the bundled packs rather than be served as an authoritative empty set.
    const gw = new StandaloneDataGateway(dir);
    const raw = new DatabaseSync(join(dir, DB_FILENAME));
    raw
      .prepare(
        `INSERT INTO installed_packs (id, namespace, pack_id, version, name, rules_json, enabled, created_at, updated_at)
         VALUES ('e', 'aka', 'empty', '1.0.0', 'Empty', '[]', 1, 0, 0)`,
      )
      .run();
    raw.close();

    const bundle = await gw.getPolicyBundle();
    expect(bundle.rulesComplete).toBeUndefined();
    expect(bundle.rules).toEqual([]);
    await gw.close();
  });

  it('falls back to bundled packs on PARTIAL corruption (one bad rule among valid ones)', async () => {
    // An enabled pack with some valid + one malformed rule: rules.length > 0, so
    // the old ladder would have served the valid SUBSET as complete — silently
    // dropping the corrupted rule with no fallback. Any invalid rule now taints
    // the snapshot, so it falls back to the bundled superset instead.
    const gw = new StandaloneDataGateway(dir);
    const raw = new DatabaseSync(join(dir, DB_FILENAME));
    raw
      .prepare(
        `INSERT INTO installed_packs (id, namespace, pack_id, version, name, rules_json, enabled, created_at, updated_at)
         VALUES ('p', 'aka', 'partial', '1.0.0', 'Partial',
                 '[{"specVersion":1,"id":"partial/ok","name":"ok","category":"secret","severity":"high","matcher":{"type":"regex","pattern":"x","flags":"g"}},{"nope":true}]',
                 1, 0, 0)`,
      )
      .run();
    raw.close();

    const bundle = await gw.getPolicyBundle();
    expect(bundle.rulesComplete).toBeUndefined();
    expect(bundle.rules).toEqual([]);
    await gw.close();
  });

  // The fallback above is correct but was SILENT, and it is the most expensive
  // decision this gateway makes on its own: one rejected entry costs the user
  // every custom rule and every per-detection enforcement action. A hook is a
  // short-lived process, so its stderr is the only channel that reaches anyone.
  describe('reports the discarded ruleset on stderr', () => {
    // High-entropy, and deliberately matching no rule — a rejected entry never
    // passed validation, so any of its own bytes may be a live credential.
    const PLANTED = 'zQf7Kp2Wx9Lm4Nv8Rt6Yh3Bd5Gj1Sc0Ae';

    function seedPack(entries: unknown[]): void {
      const raw = new DatabaseSync(join(dir, DB_FILENAME));
      raw
        .prepare(
          `INSERT INTO installed_packs (id, namespace, pack_id, version, name, rules_json, enabled, created_at, updated_at)
           VALUES ('c1', 'custom', 'mine', '1.0.0', 'Mine', ?, 1, 0, 0)`,
        )
        .run(JSON.stringify(entries));
      raw.close();
    }

    function scanRule(id: string): Record<string, unknown> {
      return {
        specVersion: 1,
        id,
        name: id,
        category: 'secret',
        severity: 'high',
        matcher: { type: 'regex', pattern: 'x', flags: 'g' },
      };
    }

    async function stderrDuring(fn: () => Promise<void>): Promise<string> {
      const chunks: string[] = [];
      const spy = vi
        .spyOn(process.stderr, 'write')
        .mockImplementation((chunk: string | Uint8Array) => {
          chunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
          return true;
        });
      try {
        await fn();
      } finally {
        spy.mockRestore();
      }
      return chunks.join('');
    }

    it('says NOTHING when the snapshot is clean', async () => {
      // The positive control for every absence assertion below: without it, a
      // gateway that had stopped writing entirely would satisfy them all.
      const gw = new StandaloneDataGateway(dir);
      seedPack([scanRule('custom/a')]);
      let complete: boolean | undefined;
      const noise = await stderrDuring(async () => {
        complete = (await gw.getPolicyBundle()).rulesComplete;
      });
      expect(complete).toBe(true); // the snapshot really was authoritative
      expect(noise).toBe('');
      await gw.close();
    });

    it('names the pack, the rule, the reason, the cost and where to look', async () => {
      const gw = new StandaloneDataGateway(dir);
      seedPack([scanRule('custom/a'), { ...scanRule('custom/b'), postValidator: ['luhn'] }]);
      let complete: boolean | undefined;
      const noise = await stderrDuring(async () => {
        complete = (await gw.getPolicyBundle()).rulesComplete;
      });

      // The DECISION is unchanged — this is about the silence, not the ladder.
      expect(complete).toBeUndefined();
      expect(noise).toContain('custom/mine "custom/b"');
      expect(noise).toContain('unrecognized_keys');
      // The cost, which is the part a bare count never conveyed.
      expect(noise).toContain('bundled packs');
      expect(noise).toContain('per-detection action is enforced');
      expect(noise).toContain('aka detections');
      // One line, so a hook's stderr stays readable.
      expect(noise.trimEnd().split('\n')).toHaveLength(1);
      await gw.close();
    });

    it('never carries a rejected entry’s own bytes', async () => {
      const gw = new StandaloneDataGateway(dir);
      seedPack([{ ...scanRule('custom/x'), id: `not a valid id ${PLANTED}`, examples: [PLANTED] }]);
      const noise = await stderrDuring(async () => {
        await gw.getPolicyBundle();
      });

      // Positive control on THESE bytes before asserting what they omit.
      expect(noise).toContain('id: invalid_format');
      expect(noise).not.toContain(PLANTED);
      // The id was unvalidated, so it is reported as absent rather than quoted.
      expect(noise).not.toContain('not a valid id');
      await gw.close();
    });

    it('reports once per gateway, not once per bundle read', async () => {
      const gw = new StandaloneDataGateway(dir);
      seedPack([{ ...scanRule('custom/b'), postValidator: ['luhn'] }]);
      const noise = await stderrDuring(async () => {
        await gw.getPolicyBundle();
        await gw.getPolicyBundle();
      });
      expect(noise.trimEnd().split('\n')).toHaveLength(1);
      await gw.close();
    });
  });

  it('records the detections inventory into installed_packs on open', async () => {
    const detections: InstalledPackInput[] = [
      {
        namespace: 'aka',
        packId: 'secrets',
        version: '2.0.0',
        name: 'Secrets & Credentials',
        rules: [
          {
            specVersion: 1,
            id: 'secrets/aws',
            name: 'aws',
            category: 'secret',
            severity: 'high',
            matcher: { type: 'regex', pattern: 'x', flags: 'g' },
          },
        ],
      },
    ];
    const gw = new StandaloneDataGateway(dir, detections);
    await gw.close();

    // Verify it landed in the shared store (the gateway exposes no pack reads).
    const raw = new DatabaseSync(join(dir, DB_FILENAME));
    const row = raw.prepare('SELECT count(*) AS c FROM installed_packs').get() as { c: number };
    raw.close();
    expect(row.c).toBe(1);
  });

  it('ensures inventory and serves facets from the local dimension', async () => {
    const gw = new StandaloneDataGateway(dir);
    const resolved = await gw.ensureInventory({
      host: {
        objectType: 'host',
        identityKey: 'machine-1',
        title: 'laptop',
        attributes: { host_name: 'laptop', os_version: '25.5.0' },
      },
      harness: {
        objectType: 'harness',
        identityKey: 'claude-code',
        title: 'Claude Code',
        attributes: { harness_version: '1.2.3' },
      },
      project: { url: 'git@github.com:org/repo.git', name: 'repo', attributes: {} },
    });
    expect(resolved.hostId).toBeTypeOf('string');

    const facets = await gw.facets();
    expect(facets.hosts).toEqual(['laptop']);
    expect(facets.harnesses).toEqual(['Claude Code']);
    expect(facets.osVersions).toEqual(['25.5.0']);
    expect(facets.projects).toEqual(['repo']);
    await gw.close();
  });

  it('reports health and daily activity from the local store', async () => {
    const gw = new StandaloneDataGateway(dir);
    const ev = event();
    await gw.recordCapture({ event: ev, findings: [finding(ev.id, { actionTaken: 'block' })] });

    const health = await gw.healthSummary();
    expect(health.findings).toBe(1);
    expect(health.byAction.block).toBe(1);
    expect(health.coverage).toBe(1);

    const days = await gw.activityByDay(7);
    expect(days).toHaveLength(7);
    const today = new Date().toISOString().slice(0, 10);
    expect(days.find((d) => d.day === today)?.blocked).toBe(1);
    await gw.close();
  });
});

describe('StandaloneDataGateway — detection exceptions', () => {
  it('rides active grants on the bundle, consumes atomically, and records blocked detections', async () => {
    const gw = new StandaloneDataGateway(dir);
    // The gateway is read-only over the key: with no key file yet, the cold
    // bundle omits `exceptions` and — decisive for upgrade footprint — no key
    // is minted by merely pulling a bundle.
    const cold = await gw.getPolicyBundle();
    expect(cold.exceptions).toBeUndefined();
    expect(existsSync(join(dir, 'exception.key'))).toBe(false);
    // Mint the key the way the write paths do (ledger/CLI), then grants ride.
    const key = loadOrCreateFingerprintKey(dir);
    expect(key.version).toBe(1);

    const raw = new DatabaseSync(join(dir, DB_FILENAME));
    const now = Date.now();
    raw
      .prepare(
        `INSERT INTO exceptions (
           id, rule_id, category, value_fingerprint, key_version, masked_value,
           scope, expires_at, max_uses, use_count, justification, created_by,
           created_via, created_at, updated_at
         ) VALUES (?, 'secrets/aws-access-key', 'secret', '0000000000000000000000000000000000000000000000000000000000000001', 1, 'AK…Q',
           'once', NULL, 1, 0, 'temp deploy', 'tester', 'cli-add', ?, ?)`,
      )
      .run(randomUUID(), now, now);
    raw.close();

    const bundle = await gw.getPolicyBundle();
    expect(bundle.exceptions).toHaveLength(1);
    const grant = bundle.exceptions?.[0];
    expect(grant?.valueFingerprint).toBe(
      '0000000000000000000000000000000000000000000000000000000000000001',
    );

    // First consume claims the single use; the second fails secure.
    expect(await gw.consumeException(grant?.id ?? '')).toBe(true);
    expect(await gw.consumeException(grant?.id ?? '')).toBe(false);
    // The exhausted grant no longer rides the bundle.
    expect((await gw.getPolicyBundle()).exceptions).toEqual([]);

    await gw.recordBlockedDetection({
      reference: 'abc123',
      ruleId: 'secrets/aws-access-key',
      category: 'secret',
      valueFingerprint: '0000000000000000000000000000000000000000000000000000000000000002',
      keyVersion: 1,
      maskedValue: 'AK…Q',
      sessionId: null,
      repo: null,
    });
    const check = new DatabaseSync(join(dir, DB_FILENAME));
    const row = check.prepare('SELECT count(*) AS c FROM blocked_detections').get() as {
      c: number;
    };
    check.close();
    expect(row.c).toBe(1);
    await gw.close();
  });
});

describe('StandaloneDataGateway — allow rules', () => {
  it('rides active allow rules on the bundle with no key file, and counts their uses', async () => {
    const gw = new StandaloneDataGateway(dir);
    expect((await gw.getPolicyBundle()).allowRules).toBeUndefined();

    const db = openLocalDatabase(dir);
    const rule = await db.allowRules.create({
      matcher: { kind: 'email-domain', domain: 'example.com' },
      label: 'example.com',
      justification: 'our domain',
      conditions: null,
      createdBy: 'tester',
      createdVia: 'cli',
    });
    db.close();

    const bundle = await gw.getPolicyBundle();
    expect(bundle.allowRules).toEqual([{ id: rule.id, matcher: rule.matcher, conditions: null }]);
    expect(existsSync(join(dir, 'exception.key'))).toBe(false);

    await gw.recordAllowRuleUse([rule.id]);
    const after = openLocalDatabase(dir);
    expect((await after.allowRules.list())[0]?.useCount).toBe(1);
    after.close();
    await gw.close();
  });
});

describe('StandaloneDataGateway — scan ledger', () => {
  it('round-trips scanned entries and filters by ruleset hash', async () => {
    const gw = new StandaloneDataGateway(dir);
    await gw.recordScanned([
      {
        path: '/repo/a.ts',
        mtime: '2026-07-02T10:00:00.000Z',
        contentHash: 'h1',
        rulesetHash: 'rs1',
      },
    ]);

    const sameRuleset = await gw.scanLedger('rs1');
    expect(sameRuleset.get('/repo/a.ts')).toEqual({
      mtime: '2026-07-02T10:00:00.000Z',
      contentHash: 'h1',
    });
    expect((await gw.scanLedger('rs2')).size).toBe(0);
    await gw.close();
  });

  it('lists ledgered paths regardless of ruleset hash', async () => {
    const gw = new StandaloneDataGateway(dir);
    await gw.recordScanned([
      {
        path: '/repo/a.ts',
        mtime: '2026-07-02T10:00:00.000Z',
        contentHash: 'h1',
        rulesetHash: 'rs1',
      },
      {
        path: '/repo/b.ts',
        mtime: '2026-07-02T10:00:00.000Z',
        contentHash: 'h2',
        rulesetHash: 'rs2',
      },
    ]);

    expect((await gw.scanLedgerPaths()).sort()).toEqual(['/repo/a.ts', '/repo/b.ts']);
    await gw.close();
  });
});

describe('StandaloneDataGateway — the repository a ledgered file was in', () => {
  it('records the key a scan read the file under, and lists it beside every path', async () => {
    const gw = new StandaloneDataGateway(dir);
    await gw.recordScanned([
      {
        path: '/repo/a.ts',
        mtime: '2026-07-02T10:00:00.000Z',
        contentHash: 'h1',
        rulesetHash: 'rs1',
        scopeKey: 'github.com/acme/work',
      },
      {
        path: '/repo/b.ts',
        mtime: '2026-07-02T10:00:00.000Z',
        contentHash: 'h2',
        rulesetHash: 'rs2',
      },
    ]);

    // Whatever ruleset a row was written under, like the path list.
    expect(await gw.scanLedgerPathKeys()).toEqual(
      new Map<string, string | undefined>([
        ['/repo/a.ts', 'github.com/acme/work'],
        ['/repo/b.ts', undefined],
      ]),
    );
    await gw.close();
  });
});

describe('rule probe verdict', () => {
  it('returns undefined for an unseen rule key', async () => {
    const gw = new StandaloneDataGateway(dir);
    expect(await gw.getRuleProbeVerdict('unseen')).toBeUndefined();
    await gw.close();
  });

  it('round-trips a verdict', async () => {
    const gw = new StandaloneDataGateway(dir);
    await gw.setRuleProbeVerdict('rule-a', 'quarantined', 150);
    expect(await gw.getRuleProbeVerdict('rule-a')).toEqual({
      verdict: 'quarantined',
      worstProbeMs: 150,
    });
    await gw.close();
  });
});

describe('staleBinaryNotice (prevention P2)', () => {
  const secretsPack: InstalledPackInput = {
    namespace: 'aka',
    packId: 'secrets',
    version: '2.0.0',
    name: 'Secrets & Credentials',
    rules: [
      {
        specVersion: 1,
        id: 'secrets/aws',
        name: 'aws',
        category: 'secret',
        severity: 'high',
        matcher: { type: 'regex', pattern: 'x', flags: 'g' },
      },
    ],
  };

  it('fires when a newer binary recorded the mirror, quoting both versions', async () => {
    // A newer CLI recorded the inventory…
    const newer = new StandaloneDataGateway(dir, [secretsPack], {
      recordedBy: 'aka-cli@0.0.2-alpha.8',
    });
    await newer.close();
    // …and a session running an older plugin generation asks.
    const gateway = new StandaloneDataGateway(dir);
    const notice = gateway.staleBinaryNotice('0.0.2-alpha.5');
    await gateway.close();
    expect(notice).toContain('v0.0.2-alpha.5');
    expect(notice).toContain('aka-cli v0.0.2-alpha.8');
    // A CLI recorded — a restart wouldn't clear it (the plugin stays behind), so
    // the call-to-action points at bringing the plugin up to match, not a restart.
    expect(notice).toContain('update the AKA plugin to match');
    expect(notice).not.toContain('newer plugin');
    expect(notice).not.toContain('restart');
  });

  it('keeps the "newer plugin" call-to-action when a newer PLUGIN recorded', async () => {
    const newer = new StandaloneDataGateway(dir, [secretsPack], {
      recordedBy: 'plugin@0.0.2-alpha.8',
    });
    await newer.close();
    const gateway = new StandaloneDataGateway(dir);
    const notice = gateway.staleBinaryNotice('0.0.2-alpha.5');
    await gateway.close();
    expect(notice).toContain('plugin v0.0.2-alpha.8');
    expect(notice).toContain('restart the session to pick up the newer plugin');
  });

  it('stays silent when this session IS the newest generation, or nothing was recorded', async () => {
    const first = new StandaloneDataGateway(dir, [secretsPack], {
      recordedBy: 'plugin@0.0.2-alpha.6',
    });
    expect(first.staleBinaryNotice('0.0.2-alpha.6')).toBeNull(); // same generation
    expect(first.staleBinaryNotice('0.0.2-alpha.8')).toBeNull(); // even newer
    await first.close();

    const fresh = mkdtempSync(join(tmpdir(), 'aka-standalone-fresh-'));
    try {
      const bare = new StandaloneDataGateway(fresh, [secretsPack]);
      expect(bare.staleBinaryNotice('0.0.2-alpha.5')).toBeNull(); // no recorded_by anywhere
      await bare.close();
    } finally {
      removeTree(fresh);
    }
  });
});

describe('capWarnEraEnforcement (warn-era migration)', () => {
  it('caps a pre-existing block category row to warn for a warn-era store', async () => {
    const seed = openLocalDatabase(dir);
    seed.policies.upsertCategoryAction('secret', 'block');
    seed.close();

    const gateway = new StandaloneDataGateway(dir);
    const result = gateway.capWarnEraEnforcement('warn');
    await gateway.close();

    expect(result).toEqual({ capped: 1 });
    const check = openLocalDatabase(dir);
    expect(check.policies.getCategoryAction('secret')).toBe('warn');
    check.close();
  });

  it('leaves a redact-era store untouched', async () => {
    const seed = openLocalDatabase(dir);
    seed.policies.upsertCategoryAction('secret', 'block');
    seed.close();

    const gateway = new StandaloneDataGateway(dir);
    const result = gateway.capWarnEraEnforcement('redact');
    await gateway.close();

    expect(result).toEqual({ capped: 0 });
    const check = openLocalDatabase(dir);
    expect(check.policies.getCategoryAction('secret')).toBe('block');
    check.close();
  });
});

// End-to-end for the reported bug: a detection's per-detection policy
// (installed_packs.policy_id — what the OSS Detections page writes) must drive
// the runtime's enforcement decision, not the seeded per-category defaults. The
// gateway + runtime are exercised together because the wiring spans both: the
// gateway synthesizes ruleId-targeted policies from policy_id, the runtime's
// resolveAction prefers them.
describe('per-detection policy drives enforcement (installed_packs.policy_id)', () => {
  const secretPack: InstalledPackInput = {
    namespace: 'aka',
    packId: 'secrets',
    version: '2.0.0',
    name: 'Secrets',
    rules: [
      {
        specVersion: 1,
        id: 'secrets/marker',
        name: 'marker',
        category: 'secret',
        severity: 'critical',
        matcher: { type: 'keyword', keywords: ['ZZTOP'], caseSensitive: false },
      },
    ],
  };

  const settings: WorkspaceSettings = {
    specVersion: 1,
    runMode: 'standalone',
    policy: 'redact',
    historicalAccess: 'session-only',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
  };

  // Seed the installed pack (so an installed_packs row exists), then optionally
  // assign it a per-detection policy via the same setPolicy the web-ui calls.
  async function seed(policyId: string | null): Promise<void> {
    const gw = new StandaloneDataGateway(dir, [secretPack]);
    await gw.close();
    if (policyId !== null) {
      const db = openLocalDatabase(dir);
      db.installedPacks.setPolicy('aka', 'secrets', policyId);
      db.close();
    }
  }

  // Run the Bash-style enforcement path (processText) against a fresh runtime,
  // which re-pulls the bundle so the just-set policy takes effect.
  async function decide(): Promise<{ action: string; text: string | null }> {
    const gw = new StandaloneDataGateway(dir, [secretPack]);
    const rt = createPluginRuntime(gw, settings, { dataDir: dir });
    try {
      const { action, text } = await rt.processText('deploy with ZZTOP now');
      return { action, text };
    } finally {
      await rt.close();
    }
  }

  it('logs (does NOT block) a secret when the detection is left unassigned — Monitor by default', async () => {
    // The exact reported symptom: a secret still blocked despite the UI showing
    // every detection as Monitor. Unassigned now resolves to monitor/log.
    await seed(null);
    expect(await decide()).toEqual({ action: 'log', text: 'deploy with ZZTOP now' });
  });

  it('logs a secret when the detection is explicitly set to Monitor', async () => {
    await seed('monitor');
    expect(await decide()).toEqual({ action: 'log', text: 'deploy with ZZTOP now' });
  });

  it('blocks when the detection is explicitly set to Block', async () => {
    await seed('block');
    expect(await decide()).toEqual({ action: 'block', text: null });
  });

  it('redacts when the detection is explicitly set to Redact', async () => {
    await seed('redact');
    const result = await decide();
    expect(result.action).toBe('redact');
    expect(result.text).not.toContain('ZZTOP');
  });

  it('warns (text intact) when the detection is explicitly set to Warn', async () => {
    await seed('warn');
    expect(await decide()).toEqual({ action: 'warn', text: 'deploy with ZZTOP now' });
  });

  // The setup wizard's standing posture writes per-CATEGORY rows. An unassigned
  // detection must follow them rather than a Monitor nobody chose.
  function setCategory(action: 'block' | 'warn'): void {
    const db = openLocalDatabase(dir);
    db.policies.upsertCategoryAction('secret', action);
    db.close();
  }

  it('an unassigned detection follows a category posture of Block', async () => {
    await seed(null);
    setCategory('block');
    expect(await decide()).toEqual({ action: 'block', text: null });
  });

  it('an assigned detection keeps its own policy over the category posture', async () => {
    await seed('warn');
    setCategory('block');
    expect(await decide()).toEqual({ action: 'warn', text: 'deploy with ZZTOP now' });
  });
});

/**
 * One `audit_events` row as it REALLY comes back.
 *
 * `findById` is `SELECT *` cast to `AuditEventRow`, so the object carries the
 * raw snake_case columns and the camelCase type is optimistic. Read what is
 * there rather than what the type claims.
 */
interface RawAuditRow {
  id: string;
  event_type: string;
  root_session_id: string | null;
}

function rawRow(db: ReturnType<typeof openLocalDatabase>, id: string): RawAuditRow | undefined {
  return db.auditEvents.findById(id);
}

describe('readCaptureStatuses', () => {
  it('reads back what the store holds', async () => {
    const gateway = new StandaloneDataGateway(dir);
    const status: WebCaptureStatus = {
      patched: true,
      live: true,
      blind: false,
      sendsSeenDom: 2,
      exchangesSeenNet: 2,
      parseFailures: 0,
      unparsedBodies: 0,
      shapeMisses: [],
      conversationEndpoints: 1,
      closed: false,
      enforcement: 'watching',
    };
    await gateway.recordAuditEvent({
      id: randomUUID(),
      eventType: 'capture_status',
      // Stamped NOW rather than at a fixed date: `readCaptureStatuses` bounds
      // its read to the last CAPTURE_STATUS_RECENCY_MS against the wall clock,
      // so a literal calendar date ages out of the window once the clock
      // passes it and this case would then read an empty store.
      startedAt: new Date().toISOString(),
      attributes: toCaptureStatusAttributes(status, 'claude-ai'),
    });
    const records = await gateway.readCaptureStatuses();
    expect(records).toHaveLength(1);
    expect(records[0]?.tool).toBe('claude-ai');
    expect(records[0]?.status).toEqual(status);
    await gateway.close();
  });
});

describe('recordAuditEvent plants the session root it FKs onto', () => {
  // There is deliberately NO case for the `event.rootSessionId !== event.id`
  // skip. Nothing at this seam can falsify it: the upsert is fill-the-stub, so
  // planting a stub for a row that is its own root writes the SAME row — same
  // id, same event_type — and the store cannot tell the two behaviours apart.
  // A case asserting the row still reads 'session' passes with the guard
  // deleted, which is a green tick over a claim nothing checked. The guard is a
  // saved statement, not a safety property; its reason lives in the comment
  // beside it.

  // The failure this covers is SILENT and lands exactly where the evidence
  // matters most. `root_session_id` is a self-FK, and INSERT OR IGNORE does not
  // suppress a foreign-key violation — so a session-scoped row written before
  // its root exists THROWS, and every caller of this port is fail-open, so the
  // throw is swallowed and the row is simply absent.
  //
  // A store with no root is not exotic: SessionStart is what writes one, and it
  // is gated and fail-open throughout — a session where it failed, was skipped,
  // or where the plugin arrived mid-session has none.
  it('lands a session-scoped row in a store with NO session root', async () => {
    const gateway = new StandaloneDataGateway(dir);
    await gateway.recordAuditEvent({
      id: 'leaf-1',
      // Any session-scoped type: what is under test is the FK planting, which
      // belongs to the WRITE rather than to one event type. `model_refusal` is
      // added by a later PR in this stack and does not exist here.
      eventType: 'tool_call',
      startedAt: '2026-09-02T10:30:00.000Z',
      rootSessionId: 'session-that-never-started',
    });
    await gateway.close();

    const check = openLocalDatabase(dir);
    try {
      // Asserted as PRESENCE, not as "did not throw": every caller of this
      // port swallows the write, so a test that only drove the call would pass
      // with nothing recorded — which is the bug.
      const row = rawRow(check, 'leaf-1');
      expect(row?.id).toBe('leaf-1');
      expect(row?.root_session_id).toBe('session-that-never-started');
      // And the stub root itself exists, which is what the FK needed.
      expect(rawRow(check, 'session-that-never-started')?.event_type).toBe('session');
    } finally {
      check.close();
    }
  });
});

describe('readSessionScopeKey', () => {
  const ENROLLED = 'github.com/org/api';
  const PERSONAL = 'github.com/me/dotfiles';

  // Roots are first-write-wins, so the attached gateway cannot read the key it
  // just handed in and call it the stored one. This is the read that tells them
  // apart.
  it('reads back the key of the first root recorded, and nothing for a session it never saw', async () => {
    const gateway = new StandaloneDataGateway(dir);
    try {
      await gateway.recordAuditEvent({
        id: 's-key',
        eventType: 'session',
        startedAt: '2026-09-02T10:30:00.000Z',
        attributes: { scope_key: PERSONAL },
      });
      await gateway.recordAuditEvent({
        id: 's-key',
        eventType: 'session',
        startedAt: '2026-09-02T10:31:00.000Z',
        attributes: { scope_key: ENROLLED },
      });

      expect(gateway.readSessionScopeKey('s-key')).toBe(PERSONAL);
      expect(gateway.readSessionScopeKey('s-absent')).toBeUndefined();
    } finally {
      await gateway.close();
    }
  });
});

describe("StandaloneDataGateway — a tool call's finding location", () => {
  it('stores the line, column and excerpt the reconciler located', async () => {
    const gw = new StandaloneDataGateway(dir);
    const context = {
      basis: 'excerpt' as const,
      firstLine: 1,
      lines: ['run innerHTML = x'],
      match: { line: 1, start: 4, end: 15 },
    };
    // The leaf hangs off its session root, which has to exist first.
    await gw.recordAuditEvent({
      id: 'sess-loc',
      eventType: 'session',
      startedAt: new Date().toISOString(),
    });
    await gw.recordToolCalls([
      {
        sessionId: 'sess-loc',
        toolUseId: 'tool-loc',
        parentId: 'sess-loc',
        rootSessionId: 'sess-loc',
        startedAt: new Date().toISOString(),
        attributes: { tool_name: 'Bash', tool_use_id: 'tool-loc' },
        inspections: [
          {
            ruleId: 'code-flaws/xss-inner-html',
            ruleName: 'innerHTML assignment',
            ruleVersion: '1',
            category: 'code_flaw',
            severity: 'high',
            span: { start: 4, end: 15 },
            maskedMatch: 'i*********=',
            actionTaken: 'log',
            confidence: 0.8,
            line: 1,
            col: 5,
            context,
          },
        ],
      },
    ]);
    await gw.close();

    const raw = new DatabaseSync(join(dir, DB_FILENAME), { readOnly: true });
    try {
      const row = raw.prepare(`SELECT line, col, context FROM inspection_findings`).get() as {
        line: number;
        col: number;
        context: string;
      };
      expect(row.line).toBe(1);
      expect(row.col).toBe(5);
      expect(JSON.parse(row.context)).toEqual(context);
    } finally {
      raw.close();
    }
  });
});

describe("StandaloneDataGateway — a tool call finding's variable name", () => {
  async function recordNamed(variableName: string | undefined): Promise<string | null> {
    const gw = new StandaloneDataGateway(dir);
    await gw.recordAuditEvent({
      id: 'sess-name',
      eventType: 'session',
      startedAt: new Date().toISOString(),
    });
    await gw.recordToolCalls([
      {
        sessionId: 'sess-name',
        toolUseId: 'tool-name',
        parentId: 'sess-name',
        rootSessionId: 'sess-name',
        startedAt: new Date().toISOString(),
        attributes: { tool_name: 'Bash', tool_use_id: 'tool-name' },
        inspections: [
          {
            ruleId: 'secrets/aws-access-key',
            ruleName: 'AWS access key',
            ruleVersion: '1',
            category: 'secret',
            severity: 'critical',
            span: { start: 18, end: 38 },
            maskedMatch: 'AKIA****************',
            actionTaken: 'log',
            confidence: 0.9,
            ...(variableName === undefined ? {} : { variableName }),
          },
        ],
      },
    ]);
    await gw.close();
    const raw = new DatabaseSync(join(dir, DB_FILENAME), { readOnly: true });
    try {
      const row = raw.prepare(`SELECT variable_name FROM inspection_findings`).get() as {
        variable_name: string | null;
      };
      return row.variable_name;
    } finally {
      raw.close();
    }
  }

  it('stores the variable name the reconciler derived', async () => {
    expect(await recordNamed('AWS_ACCESS_KEY_ID')).toBe('AWS_ACCESS_KEY_ID');
  });

  it('stores no name for a finding that carries none', async () => {
    expect(await recordNamed(undefined)).toBeNull();
  });
});
