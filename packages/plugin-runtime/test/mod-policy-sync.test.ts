import { randomUUID } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { readModPolicySnapshot, regexProbeKey } from '@akasecurity/persistence';
import type * as PluginSdk from '@akasecurity/plugin-sdk';
import type { DataGateway, RuleProber } from '@akasecurity/plugin-sdk';
import { bundledDetections, createIsolatedScanner, ruleProbeKey } from '@akasecurity/plugin-sdk';
import type { PolicyBundle, Rule } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { modPolicyInputFromBundle, syncModPolicySnapshot } from '../src/mod-policy-sync.ts';
import { StandaloneDataGateway } from '../src/standalone-gateway.ts';

// The real scanner, except where one case replaces it.
vi.mock('@akasecurity/plugin-sdk', async (importOriginal) => {
  const actual = await importOriginal<typeof PluginSdk>();
  return { ...actual, createIsolatedScanner: vi.fn(actual.createIsolatedScanner) };
});

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'aka-mod-sync-'));
});

afterEach(() => {
  removeTree(dir);
});

function bundle(extra: Partial<PolicyBundle> = {}): PolicyBundle {
  return {
    version: 'test',
    policies: [],
    customKeywords: [],
    fetchedAt: '2026-10-09T00:00:00.000Z',
    ...extra,
  };
}

const CUSTOM_RULE: Rule = {
  specVersion: 1,
  id: 'acme/one',
  name: 'Acme',
  category: 'custom',
  severity: 'high',
  matcher: { type: 'keyword', keywords: ['marker'], caseSensitive: false },
};

describe('modPolicyInputFromBundle', () => {
  it('takes a complete bundle’s rules as the whole ruleset', () => {
    const input = modPolicyInputFromBundle(bundle({ rulesComplete: true, rules: [CUSTOM_RULE] }));

    expect(input.rules?.map((r) => r.id)).toEqual(['acme/one']);
  });

  it('puts the bundled packs beside rules a bundle that is not complete adds', () => {
    const input = modPolicyInputFromBundle(bundle({ rules: [CUSTOM_RULE] }));
    const bundled = bundledDetections().flatMap((p) => p.rules).length;

    expect(input.rules).toHaveLength(bundled + 1);
    expect(input.rules?.at(-1)?.id).toBe('acme/one');
  });

  it('leaves the bundled packs in force when the bundle carries no rules', () => {
    expect(modPolicyInputFromBundle(bundle()).rules).toBeUndefined();
    expect(modPolicyInputFromBundle(bundle({ rules: [] })).rules).toBeUndefined();
  });

  it('names the rules of active exceptions', () => {
    const input = modPolicyInputFromBundle(
      bundle({
        exceptions: [
          {
            id: randomUUID(),
            ruleId: 'acme/one',
            valueFingerprint: 'f'.repeat(64),
            keyVersion: 1,
            capability: 'suppress',
            expiresAt: null,
            maxUses: null,
            useCount: 0,
            conditions: null,
          },
        ],
      }),
    );

    expect([...input.exceptionRuleIds]).toEqual(['acme/one']);
  });
});

describe('syncModPolicySnapshot', () => {
  const gatewayOf = (get: () => Promise<PolicyBundle>): DataGateway =>
    ({ getPolicyBundle: get }) as unknown as DataGateway;

  it('writes the snapshot of the gateway’s effective policy', async () => {
    await syncModPolicySnapshot(
      gatewayOf(() =>
        Promise.resolve(
          bundle({
            policies: [
              {
                id: randomUUID(),
                scope: 'global',
                target: { ruleId: 'acme/one' },
                action: 'redact',
                enabled: true,
              },
            ],
          }),
        ),
      ),
      dir,
    );

    expect(readModPolicySnapshot(dir)?.ruleActions).toEqual({ 'acme/one': 'redact' });
  });

  it('never throws, and leaves the last snapshot, when the policy cannot be read', async () => {
    await syncModPolicySnapshot(
      gatewayOf(() => Promise.resolve(bundle())),
      dir,
    );
    const before = readModPolicySnapshot(dir);

    await expect(
      syncModPolicySnapshot(
        gatewayOf(() => Promise.reject(new Error('store gone'))),
        dir,
      ),
    ).resolves.toBeUndefined();

    expect(readModPolicySnapshot(dir)).toEqual(before);
  });
});

describe('only rules safe to run unguarded reach the snapshot', () => {
  const rule = (id: string, pattern: string): Rule => ({
    specVersion: 1,
    id,
    name: id,
    category: 'custom',
    severity: 'high',
    matcher: { type: 'regex', pattern, flags: 'g', captureGroup: undefined },
  });

  // A custom pack is an installed row the available mirror does not hold.
  function gatewayWithCustom(rules: Rule[]): StandaloneDataGateway {
    const gateway = new StandaloneDataGateway(dir, bundledDetections());
    const raw = new DatabaseSync(join(dir, 'aka.db'));
    try {
      raw
        .prepare(
          `INSERT INTO installed_packs (id, namespace, pack_id, version, name, rules_json, enabled, policy_id, created_at, updated_at)
           VALUES ('c1', 'acme', 'custom', '1.0.0', 'custom', :rulesJson, 1, NULL, 1, 1)`,
        )
        .run({ rulesJson: JSON.stringify(rules) });
    } finally {
      raw.close();
    }
    return gateway;
  }

  const ids = (): string[] => (readModPolicySnapshot(dir)?.rules ?? []).map((r) => r.id);

  // A missing key must fail the case rather than look up an empty one.
  const probeKey = (r: Rule): string => {
    const key = ruleProbeKey(r);
    if (key === undefined) throw new Error(`${r.id} has no probe key`);
    return key;
  };

  it('derives the probe key the SDK derives', () => {
    const r = rule('acme/one', 'ACME-[0-9]{6}');
    expect(regexProbeKey({ pattern: 'ACME-[0-9]{6}', flags: 'g' })).toBe(ruleProbeKey(r));
  });

  // This holds on a loaded machine too: a catastrophic pattern is
  // measured in a thread that is killed at its deadline, and no amount of CPU
  // contention can make it look fast.
  it('never carries a catastrophic custom regex', async () => {
    const gateway = gatewayWithCustom([
      rule('acme/redos', '(a+)+$'),
      rule('acme/ticket', 'ACME-[0-9]{6}'),
    ]);
    try {
      await syncModPolicySnapshot(gateway, dir);
    } finally {
      await gateway.close();
    }

    expect(ids()).not.toContain('acme/redos');
    // The bundled packs the binary ships are all still there.
    expect(ids()).toContain('secrets/twilio-key');
  });

  // A pass without a verdict stores nothing and leaves the rule out, so a later pass
  // times it again. The prober gives each answer in turn, whatever the machine does.
  it('carries a custom regex once a later pass has timed it', async () => {
    const acme = rule('acme/ticket', 'ACME-[0-9]{6}');
    const answers: Awaited<ReturnType<RuleProber['probe']>>[] = [
      { status: 'unavailable', reason: 'worker could not start' },
      { status: 'ok', verdict: 'safe', worstMs: 1, corroboratedMs: 1 },
    ];
    let probes = 0;
    const prober: RuleProber = {
      probe: () => {
        const answer = answers[probes];
        probes += 1;
        return answer ? Promise.resolve(answer) : Promise.reject(new Error('probed again'));
      },
    };
    const gateway = gatewayWithCustom([acme]);
    try {
      await syncModPolicySnapshot(gateway, dir, prober);
      expect(ids()).not.toContain('acme/ticket');
      expect(await gateway.getRuleProbeVerdict(probeKey(acme))).toBeUndefined();

      await syncModPolicySnapshot(gateway, dir, prober);
      expect(ids()).toContain('acme/ticket');

      // The stored verdict answers from here on.
      await syncModPolicySnapshot(gateway, dir, prober);
      expect(ids()).toContain('acme/ticket');
    } finally {
      await gateway.close();
    }

    expect(probes).toBe(2);
  });

  // The real default scanner. On a busy machine one pass can end without a verdict,
  // which stores nothing, so the sync is repeated until it has one.
  it('carries a safe custom regex timed by its default scanner', async () => {
    const gateway = gatewayWithCustom([rule('acme/ticket', 'ACME-[0-9]{6}')]);
    try {
      await vi.waitFor(
        async () => {
          await syncModPolicySnapshot(gateway, dir);
          expect(ids()).toContain('acme/ticket');
        },
        { timeout: 30_000, interval: 100 },
      );
    } finally {
      await gateway.close();
    }
  }, 40_000);

  // A session start passes no prober. The scanner the sync would build is replaced, so
  // that the case is about what it is built with and closing it, not about a timing.
  it('builds its own scanner without a prober, and closes it', async () => {
    const probe = vi.fn<RuleProber['probe']>(() =>
      Promise.resolve({ status: 'ok', verdict: 'safe', worstMs: 1, corroboratedMs: 1 }),
    );
    const close = vi.fn(() => Promise.resolve());
    vi.mocked(createIsolatedScanner).mockClear();
    vi.mocked(createIsolatedScanner).mockReturnValueOnce({
      probe,
      close,
    } as unknown as ReturnType<typeof createIsolatedScanner>);
    const gateway = gatewayWithCustom([rule('acme/ticket', 'ACME-[0-9]{6}')]);
    try {
      await syncModPolicySnapshot(gateway, dir);
    } finally {
      await gateway.close();
    }

    expect(createIsolatedScanner).toHaveBeenCalledExactlyOnceWith({
      verified: [],
      unverified: [],
    });
    expect(probe.mock.calls.map(([r]) => r.id)).toEqual(['acme/ticket']);
    expect(close).toHaveBeenCalledOnce();
    expect(ids()).toContain('acme/ticket');
  });

  // The rest of the safe half is not left to a wall clock: how long the real prober's battery
  // takes depends on how busy the machine is, and a pattern it times slow under
  // load is excluded (correctly) and then absent from the snapshot. A prober that
  // reports the timing the test chooses makes "carries a safe one once timed"
  // about what the sync does with a verdict and nothing else.
  it('carries a custom regex the prober times safe, and caches that verdict', async () => {
    const probed: string[] = [];
    const prober: RuleProber = {
      probe: (r) => {
        probed.push(r.id);
        return Promise.resolve({ status: 'ok', verdict: 'safe', worstMs: 1, corroboratedMs: 1 });
      },
    };
    const gateway = gatewayWithCustom([rule('acme/ticket', 'ACME-[0-9]{6}')]);
    try {
      await syncModPolicySnapshot(gateway, dir, prober);
      expect(await gateway.getRuleProbeVerdict(probeKey(rule('x', 'ACME-[0-9]{6}')))).toMatchObject(
        {
          verdict: 'safe',
        },
      );
    } finally {
      await gateway.close();
    }

    expect(probed).toEqual(['acme/ticket']);
    expect(ids()).toContain('acme/ticket');
    expect(ids()).toContain('secrets/twilio-key');
  });

  it('leaves out a custom regex the prober times over budget, and one it could not time', async () => {
    const prober: RuleProber = {
      probe: (r) =>
        Promise.resolve(
          r.id === 'acme/slow'
            ? { status: 'ok', verdict: 'over-budget', worstMs: 9000, corroboratedMs: 9000 }
            : { status: 'unavailable', reason: 'worker could not start' },
        ),
    };
    const gateway = gatewayWithCustom([
      rule('acme/slow', 'SLOW-[0-9]{6}'),
      rule('acme/unknown', 'UNKNOWN-[0-9]{6}'),
    ]);
    try {
      await syncModPolicySnapshot(gateway, dir, prober);
    } finally {
      await gateway.close();
    }

    expect(ids()).not.toContain('acme/slow');
    expect(ids()).not.toContain('acme/unknown');
  });

  it('never carries a rule the quarantine cache holds', async () => {
    const gateway = gatewayWithCustom([rule('acme/ticket', 'ACME-[0-9]{6}')]);
    await gateway.setRuleProbeVerdict(
      regexProbeKey({ pattern: 'ACME-[0-9]{6}', flags: 'g' }),
      'quarantined',
      5000,
    );
    try {
      await syncModPolicySnapshot(gateway, dir);
    } finally {
      await gateway.close();
    }

    expect(ids()).not.toContain('acme/ticket');
  });

  it('never carries a shipped rule that has been quarantined', async () => {
    const gateway = new StandaloneDataGateway(dir, bundledDetections());
    const twilio = bundledDetections()
      .flatMap((p) => p.rules)
      .find((r) => r.id === 'secrets/twilio-key');
    if (twilio?.matcher.type !== 'regex') throw new Error('expected a regex rule');
    await gateway.setRuleProbeVerdict(
      regexProbeKey({ pattern: twilio.matcher.pattern, flags: twilio.matcher.flags }),
      'quarantined',
      5000,
    );
    try {
      await syncModPolicySnapshot(gateway, dir);
    } finally {
      await gateway.close();
    }

    expect(ids()).not.toContain('secrets/twilio-key');
  });
});
