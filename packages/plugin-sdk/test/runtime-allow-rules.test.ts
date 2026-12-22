import { randomUUID } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type {
  AllowRuleBundleEntry,
  AllowRuleMatcher,
  ExceptionConditions,
  PolicyBundle,
  WorkspaceSettings,
} from '@akasecurity/schema';
import { IDENTITY_ATTRIBUTE_RULES } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { pathMatchesGlob } from '../src/allow-rule-match.ts';
import type { CaptureRecord, DataGateway } from '../src/data-gateway.ts';
import { identityFingerprint, loadOrCreateFingerprintKey } from '../src/fingerprint.ts';
import { registerBundledPacks, registerRulePack } from '../src/rule-packs.ts';
import { createPluginRuntime } from '../src/runtime.ts';

registerBundledPacks();
registerRulePack('allow-rule-test-pack', [
  {
    specVersion: 1,
    id: 'allow/secret-marker',
    name: 'Allow-rule test secret marker',
    category: 'secret',
    severity: 'critical',
    matcher: { type: 'keyword', keywords: ['ALLOW_SECRET_MARKER'] },
    examples: ['ALLOW_SECRET_MARKER'],
  },
]);

// Built from parts so no address sits in this file as a literal.
const AT = String.fromCharCode(64);
const OWN_EMAIL = ['jane.doe', AT, 'example.com'].join('');
const OWN_EMAIL_MIXED = ['Jane.Doe', AT, 'Example.COM'].join('');
const OTHER_EMAIL = ['someone', AT, 'elsewhere.org'].join('');
const SUBDOMAIN_EMAIL = ['ops', AT, 'eu.example.com'].join('');
const NAME_LABEL = 'My name is';

function settings(): WorkspaceSettings {
  return {
    specVersion: 1,
    runMode: 'standalone',
    policy: 'redact',
    historicalAccess: 'full',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
  };
}

function bundle(allowRules: AllowRuleBundleEntry[]): PolicyBundle {
  return {
    version: 'test',
    policies: [
      {
        id: randomUUID(),
        scope: 'global',
        target: { category: 'pii' },
        action: 'redact',
        enabled: true,
      },
      {
        id: randomUUID(),
        scope: 'global',
        target: { category: 'secret' },
        action: 'block',
        enabled: true,
      },
    ],
    allowRules,
    customKeywords: [],
    fetchedAt: new Date().toISOString(),
  };
}

function rule(matcher: AllowRuleMatcher, conditions: ExceptionConditions | null = null) {
  return { id: randomUUID(), matcher, conditions } satisfies AllowRuleBundleEntry;
}

interface FakeGateway extends DataGateway {
  records: CaptureRecord[];
  used: string[][];
}

function fakeGateway(b: PolicyBundle): FakeGateway {
  const records: CaptureRecord[] = [];
  const used: string[][] = [];
  const base = {
    getPolicyBundle: () => Promise.resolve(b),
    recordCapture: (record: CaptureRecord) => {
      records.push(record);
      return Promise.resolve();
    },
    consumeException: () => Promise.resolve(false),
    recordBlockedDetection: () => Promise.resolve(),
    recordAllowRuleUse: (ids: readonly string[]) => {
      used.push([...ids]);
      return Promise.resolve();
    },
    getRuleProbeVerdict: () => Promise.resolve(undefined),
    setRuleProbeVerdict: () => Promise.resolve(),
    openAtRestKeysForPath: () => Promise.resolve([]),
    resolvedAtRestKeysForPath: () => Promise.resolve([]),
    insertResolution: () => Promise.resolve(),
    ensureInventory: () => Promise.resolve({}),
    close: () => Promise.resolve(),
  };
  // Only the members a capture reaches are implemented.
  return { records, used, ...base } as unknown as FakeGateway;
}

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'aka-runtime-allow-'));
});

afterEach(() => {
  removeTree(dir);
});

function identityRule(attribute: 'email' | 'name', value: string, keyVersion?: number) {
  const key = loadOrCreateFingerprintKey(dir);
  return rule({
    kind: 'identity',
    attribute,
    fingerprints: IDENTITY_ATTRIBUTE_RULES[attribute].map((ruleId) => ({
      ruleId,
      valueFingerprint: identityFingerprint(key, ruleId, value),
    })),
    keyVersion: keyVersion ?? key.version,
  });
}

async function capture(
  b: PolicyBundle,
  text: string,
  metadata?: { repo?: string; filePath?: string },
  scopeKey?: string,
  repoKey?: string,
) {
  const gw = fakeGateway(b);
  const rt = createPluginRuntime(gw, settings(), { dataDir: dir });
  const result = await rt.capture({
    kind: 'prompt',
    sourceTool: 'claude-code',
    text,
    ...(metadata ? { metadata } : {}),
    ...(scopeKey === undefined ? {} : { scopeKey }),
    ...(repoKey === undefined ? {} : { repoKey }),
  });
  await rt.close();
  return { result, gw };
}

describe('allow rules — identity', () => {
  it('lets your own email through in any spelling, records the hit and counts the use', async () => {
    const own = identityRule('email', OWN_EMAIL);
    const { result, gw } = await capture(bundle([own]), `mail me at ${OWN_EMAIL_MIXED} please`);

    expect(result.action).toBe('log');
    expect(result.text).toContain(OWN_EMAIL_MIXED);
    expect(gw.records[0]?.findings).toEqual([]);
    expect(gw.records[0]?.excepted).toEqual([
      expect.objectContaining({ exceptionId: own.id, ruleId: 'core-pii/email' }),
    ]);
    expect(gw.used).toEqual([[own.id]]);
  });

  it('still redacts somebody else’s email beside yours', async () => {
    const own = identityRule('email', OWN_EMAIL);
    const { result, gw } = await capture(bundle([own]), `cc ${OWN_EMAIL} and ${OTHER_EMAIL}`);

    expect(result.action).toBe('redact');
    expect(result.text).toContain(OWN_EMAIL);
    expect(result.text).not.toContain(OTHER_EMAIL);
    expect(gw.records[0]?.findings.map((f) => f.ruleId)).toEqual(['core-pii/email']);
    expect(gw.records[0]?.excepted).toHaveLength(1);
  });

  it('matches your name in the text after its label, and not someone else’s', async () => {
    const own = identityRule('name', 'Jane Doe');
    const mine = await capture(bundle([own]), `${NAME_LABEL} jane  doe, hello`);
    expect(mine.gw.records[0]?.findings).toEqual([]);
    expect(mine.gw.records[0]?.excepted?.[0]?.ruleId).toBe('core-pii/name');

    const theirs = await capture(bundle([own]), `${NAME_LABEL} John Roe, hello`);
    expect(theirs.gw.records[0]?.findings.map((f) => f.ruleId)).toEqual(['core-pii/name']);
    expect(theirs.gw.records[0]?.excepted).toBeUndefined();
  });

  it('applies nothing for an identity rule written under another key version', async () => {
    const stale = identityRule('email', OWN_EMAIL, 99);
    const { gw } = await capture(bundle([stale]), `mail ${OWN_EMAIL}`);
    expect(gw.records[0]?.findings).toHaveLength(1);
    expect(gw.used).toEqual([]);
  });
});

describe('allow rules — a policy that only records', () => {
  it.each(['log', 'warn'] as const)('does not count your own email under %s', async (action) => {
    const own = identityRule('email', OWN_EMAIL);
    const b = bundle([own]);
    b.policies = b.policies.map((policy) => ({ ...policy, action }));
    const { result, gw } = await capture(b, `mail ${OWN_EMAIL} and ${OTHER_EMAIL}`);
    expect(gw.records[0]?.findings).toHaveLength(1);
    expect(gw.records[0]?.excepted).toHaveLength(1);
    expect(result.action).toBe(action);
  });
});

describe('allow rules — email domain', () => {
  it('lets addresses at the domain and its subdomains through, and no other', async () => {
    const domain = rule({ kind: 'email-domain', domain: 'example.com' });
    const { gw } = await capture(
      bundle([domain]),
      `${OWN_EMAIL} ${SUBDOMAIN_EMAIL} ${OTHER_EMAIL}`,
    );

    expect(gw.records[0]?.excepted?.map((hit) => hit.exceptionId)).toEqual([domain.id, domain.id]);
    expect(gw.records[0]?.findings).toHaveLength(1);
    expect(gw.used).toEqual([[domain.id]]);
  });
});

describe('allow rules — path', () => {
  const fixtures = rule(
    { kind: 'path', glob: 'test/fixtures/', category: 'secret' },
    { repo: 'github.com/acme/payments-api' },
  );

  const REPO = 'github.com/acme/payments-api';
  const FILE = '/work/payments-api/test/fixtures/keys.json';

  it('lets a secret through in a matching file of the named repository', async () => {
    const { result, gw } = await capture(
      bundle([fixtures]),
      'key = ALLOW_SECRET_MARKER',
      { filePath: FILE },
      REPO,
    );
    expect(result.action).toBe('log');
    expect(gw.records[0]?.excepted?.[0]?.exceptionId).toBe(fixtures.id);
  });

  it.each([
    ['outside the glob', { filePath: '/work/payments-api/src/keys.ts' }, REPO],
    ['in another repository of the same name', { filePath: FILE }, 'github.com/fork/payments-api'],
    ['in a checkout with no identity', { filePath: FILE }, undefined],
    ['with no file path', {}, REPO],
  ])('enforces %s', async (_, metadata, scopeKey) => {
    const { result } = await capture(
      bundle([fixtures]),
      'key = ALLOW_SECRET_MARKER',
      { repo: 'payments-api', ...metadata },
      scopeKey,
    );
    expect(result.action).toBe('block');
  });

  it('lets it through in that repository when the capture is keyed by its account', async () => {
    const run = (repoKey: string) =>
      capture(
        bundle([fixtures]),
        'key = ALLOW_SECRET_MARKER',
        { filePath: FILE },
        'agent:work:acme',
        repoKey,
      );
    expect((await run(REPO)).result.action).toBe('log');
    expect((await run('github.com/fork/payments-api')).result.action).toBe('block');
  });

  it('matches a Windows path', async () => {
    const { result } = await capture(
      bundle([fixtures]),
      'key = ALLOW_SECRET_MARKER',
      { filePath: 'C:\\work\\payments-api\\test\\fixtures\\keys.json' },
      REPO,
    );
    expect(result.action).toBe('log');
  });

  it('does not reach another category', async () => {
    const piiOnly = rule({ kind: 'path', glob: 'test/fixtures/', category: 'pii' });
    const { result } = await capture(bundle([piiOnly]), 'key = ALLOW_SECRET_MARKER', {
      filePath: '/work/x/test/fixtures/keys.json',
    });
    expect(result.action).toBe('block');
  });
});

describe('glob matching', () => {
  it.each([
    ['fixtures/*.json', '/a/b/fixtures/x.json', true],
    ['fixtures/*.json', '/a/b/fixtures/deep/x.json', false],
    ['fixtures/**/*.json', '/a/fixtures/deep/x.json', true],
    ['fixtures/**/*.json', '/a/fixtures/x.json', true],
    ['/abs/only/**', '/abs/only/x', true],
    ['/abs/only/**', '/elsewhere/abs/only/x', false],
    ['a.b/c?.txt', '/x/a.b/c1.txt', true],
    ['a.b/c?.txt', '/x/aXb/c1.txt', false],
    ['test/fixtures/', '/r/test/fixtures/a/b.ts', true],
    ['test/fixtures/', '/r/mytest/fixtures/a.ts', false],
    ['test/fixtures/', '/r/test/fixtures/../../src/a.ts', false],
    ['test/fixtures/', 'C:\\r\\test\\fixtures\\..\\..\\src\\a.ts', false],
  ])('%s against %s is %s', (glob, path, expected) => {
    expect(pathMatchesGlob(path, glob)).toBe(expected);
  });

  it('visits a bounded number of steps on a hostile path', () => {
    // A backtracking matcher is exponential in the wildcards here and never returns.
    expect(pathMatchesGlob(`/${'a'.repeat(4000)}`, `${'*a'.repeat(60)}b`)).toBe(false);
    expect(pathMatchesGlob('/a'.repeat(1000), `${'**/'.repeat(60)}zz`)).toBe(false);
  });
});

describe('allow rules — a use counter that fails', () => {
  it.each([
    [
      'throws',
      () => {
        throw new Error('store locked');
      },
    ],
    ['rejects', () => Promise.reject(new Error('store locked'))],
  ])('still lets the value through when it %s', async (_how, recordAllowRuleUse) => {
    const domain = rule({ kind: 'email-domain', domain: 'example.com' });
    const gw = { ...fakeGateway(bundle([domain])), recordAllowRuleUse };
    const rt = createPluginRuntime(gw, settings(), { dataDir: dir });
    const result = await rt.capture({ kind: 'prompt', sourceTool: 'claude-code', text: OWN_EMAIL });
    await rt.close();
    expect(result.action).toBe('log');
    expect(gw.records[0]?.excepted).toHaveLength(1);
  });
});
