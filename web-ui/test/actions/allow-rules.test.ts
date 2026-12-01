import type * as NodeOs from 'node:os';

import {
  dataDir,
  identityFingerprint,
  loadOrCreateFingerprintKey,
  type LocalDatabase,
  openLocalDatabase,
} from '@akasecurity/persistence';
import { bundledDetections } from '@akasecurity/plugin-sdk';
import type { AllowRule } from '@akasecurity/schema';
import { toAllowRuleDescriptor } from '@akasecurity/schema';
import type { ComponentProps, ReactElement } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { AllowRuleDetailClient } from '../../app/(app)/allow-rules/[id]/AllowRuleDetailClient.tsx';
import AllowRuleDetailPage from '../../app/(app)/allow-rules/[id]/page.tsx';
import {
  type ActionResult,
  createAllowRule,
  revokeAllowRule,
} from '../../app/(app)/allow-rules/actions.ts';
import { AllowRulesClient } from '../../app/(app)/allow-rules/AllowRulesClient.tsx';
import AllowRulesPage from '../../app/(app)/allow-rules/page.tsx';
import { expectNoEchoOf } from '../helpers/no-echo.ts';
import { storeBytes } from '../helpers/store-bytes.ts';
import { withBundledPacks } from '../helpers/store-templates.ts';
import { tempHomes } from '../helpers/temp-home.ts';

// The allow rule actions and routes against a real store and key file; only
// `homedir()` is redirected and `next/cache` stubbed.
const osHome = vi.hoisted(() => ({ dir: '' }));
vi.mock('node:os', async (importActual) => {
  const actual = await importActual<typeof NodeOs>();
  return { ...actual, homedir: () => osHome.dir };
});
vi.mock('next/cache', () => ({ revalidatePath: () => undefined }));

const AT = String.fromCharCode(64);
// Built from parts so no literal address lives in this file.
const EMAIL = ['alice.owner', AT, 'example.com'].join('');
const OTHER_EMAIL = ['bob', AT, 'example.org'].join('');
const PHONE = bundledDetections()
  .flatMap((p) => p.rules)
  .find((r) => r.id === 'core-pii/phone-us')?.examples?.[0];
if (PHONE === undefined) throw new Error('core-pii/phone-us has no example');

const newHome = tempHomes('aka-web-allow-');
let dir: string;

function resetSingleton(): void {
  const store = globalThis as unknown as { __akaDb?: LocalDatabase };
  store.__akaDb?.close();
  delete store.__akaDb;
}

beforeEach(() => {
  const home = newHome();
  osHome.dir = home;
  dir = dataDir();
  withBundledPacks.seed(dir);
  resetSingleton();
});

afterEach(() => {
  resetSingleton();
});

async function rules(): Promise<AllowRule[]> {
  const store = openLocalDatabase(dir);
  try {
    return await store.allowRules.list({ includeRevoked: true });
  } finally {
    store.close();
  }
}

const createRaw = createAllowRule as unknown as (input: unknown) => Promise<ActionResult>;
const revokeRaw = revokeAllowRule as unknown as (
  id: unknown,
  reason: unknown,
) => Promise<ActionResult>;

describe('createAllowRule', () => {
  it('writes an identity rule as fingerprints and a masked label, never the value', async () => {
    const result = await createAllowRule({
      kind: 'identity',
      attribute: 'email',
      value: EMAIL,
      reason: 'my own address',
    });
    expect(result).toEqual({ ok: true });

    const [rule] = await rules();
    expect(rule).toBeDefined();
    if (rule?.matcher.kind !== 'identity') throw new Error('expected an identity rule');
    const key = loadOrCreateFingerprintKey(dir);
    expect(rule.matcher.attribute).toBe('email');
    expect(rule.matcher.keyVersion).toBe(key.version);
    expect(rule.matcher.fingerprints).toEqual([
      {
        ruleId: 'core-pii/email',
        valueFingerprint: identityFingerprint(key, 'core-pii/email', EMAIL),
      },
    ]);
    expect(rule.label).not.toBe(EMAIL);
    expect(rule.createdVia).toBe('web');
    expect(rule.conditions).toBeNull();

    expect(JSON.stringify(rule)).not.toContain(EMAIL);
    const descriptor = JSON.stringify(toAllowRuleDescriptor(rule));
    expect(descriptor).not.toContain(EMAIL);
    expect(descriptor).not.toContain(rule.matcher.fingerprints[0]?.valueFingerprint ?? 'x');
    expect(storeBytes(dir)).not.toContain(EMAIL);
  });

  it('writes one fingerprint per phone rule', async () => {
    const result = await createAllowRule({
      kind: 'identity',
      attribute: 'phone',
      value: PHONE,
      reason: 'my own number',
    });
    expect(result).toEqual({ ok: true });
    const [rule] = await rules();
    if (rule?.matcher.kind !== 'identity') throw new Error('expected an identity rule');
    expect(rule.matcher.fingerprints.map((fp) => fp.ruleId).sort()).toEqual([
      'core-pii/phone-intl',
      'core-pii/phone-us',
    ]);
    // The example is in the installed ruleset snapshot, so the row is checked rather than the store.
    expect(JSON.stringify(rule)).not.toContain(PHONE);
  });

  it('refuses an email value the rules do not detect, without echoing it', async () => {
    const value = 'qzxw-plain-token-9';
    const result = await createAllowRule({
      kind: 'identity',
      attribute: 'email',
      value,
      reason: 'mine',
    });
    expect(result.ok).toBe(false);
    expectNoEchoOf(result.error, value);
    expect(await rules()).toEqual([]);
  });

  it('writes an email-domain rule, normalized', async () => {
    const result = await createAllowRule({
      kind: 'email-domain',
      domain: `${AT}Example.COM`,
      reason: 'my company',
    });
    expect(result).toEqual({ ok: true });
    const [rule] = await rules();
    expect(rule?.matcher).toEqual({ kind: 'email-domain', domain: 'example.com' });
    expect(rule?.label).toBe('example.com');
  });

  it('refuses a public mailbox domain', async () => {
    const result = await createAllowRule({
      kind: 'email-domain',
      domain: 'gmail.com',
      reason: 'mine',
    });
    expect(result.ok).toBe(false);
    expect(result.error).toContain('public mailbox provider');
    expect(await rules()).toEqual([]);
  });

  it('writes a path rule, narrowed to a repository and one detection rule', async () => {
    const result = await createAllowRule({
      kind: 'path',
      glob: 'test/fixtures/**',
      category: 'secret',
      ruleId: 'secrets/aws-access-key',
      repo: 'github.com/acme/app',
      reason: 'fixtures',
    });
    expect(result).toEqual({ ok: true });
    const [rule] = await rules();
    expect(rule?.matcher).toEqual({
      kind: 'path',
      glob: 'test/fixtures/**',
      category: 'secret',
      ruleId: 'secrets/aws-access-key',
    });
    expect(rule?.conditions).toEqual({ repo: 'github.com/acme/app' });
  });

  it.each(['app', 'acme/app', 'src/acme/app'])(
    'refuses the repository %s, which names no one repository',
    async (repo) => {
      const res = await createAllowRule({
        kind: 'path',
        glob: 'test/fixtures/',
        category: 'pii',
        repo,
        reason: 'x',
      });
      expect(res.ok).toBe(false);
      expect(res.error).toMatch(/Name one repository/);
      expect(await rules()).toHaveLength(0);
    },
  );

  it('refuses a secret path rule with no repository', async () => {
    const result = await createAllowRule({
      kind: 'path',
      glob: 'test/fixtures/**',
      category: 'secret',
      reason: 'fixtures',
    });
    expect(result).toEqual({
      ok: false,
      error: 'A path rule for secrets must be limited to one repository.',
    });
    expect(await rules()).toEqual([]);
  });

  it('refuses a match-all glob', async () => {
    const result = await createAllowRule({
      kind: 'path',
      glob: '**',
      category: 'pii',
      reason: 'everything',
    });
    expect(result.ok).toBe(false);
    expect(result.error).toContain('matches every file');
  });

  it('refuses a duplicate of an active rule', async () => {
    const input = { kind: 'email-domain', domain: 'example.com', reason: 'mine' } as const;
    expect(await createAllowRule(input)).toEqual({ ok: true });
    const second = await createAllowRule(input);
    expect(second.ok).toBe(false);
    expect(second.error).toContain('already covers this');
    expect(await rules()).toHaveLength(1);
  });

  it('requires a reason', async () => {
    const result = await createAllowRule({
      kind: 'email-domain',
      domain: 'example.com',
      reason: ' ',
    });
    expect(result).toEqual({ ok: false, error: 'A reason is required — it is the audit trail.' });
  });

  it('names the malformed field and never echoes its value', async () => {
    expect(await createRaw(null)).toMatchObject({ ok: false });
    const wrongKind = await createRaw({ kind: 'everything', reason: 'x' });
    expect(wrongKind.error).toContain("'kind'");
    const wrongValue = await createRaw({
      kind: 'identity',
      attribute: 'email',
      value: { toString: () => OTHER_EMAIL },
      reason: 'x',
    });
    expect(wrongValue.error).toContain("'value'");
    expectNoEchoOf(wrongValue.error, OTHER_EMAIL);
    const wrongCategory = await createRaw({
      kind: 'path',
      glob: 'test/**',
      category: 'financial',
      repo: 'github.com/acme/app',
      reason: 'x',
    });
    expect(wrongCategory.error).toContain("'category'");
    expect(await rules()).toEqual([]);
  });
});

describe('revokeAllowRule', () => {
  it('revokes an active rule once, recording who and why', async () => {
    await createAllowRule({ kind: 'email-domain', domain: 'example.com', reason: 'mine' });
    const [rule] = await rules();
    if (rule === undefined) throw new Error('no rule written');

    expect(await revokeAllowRule(rule.id, 'left the company')).toEqual({ ok: true });
    const [after] = await rules();
    expect(after?.revokedAt).not.toBeNull();
    expect(after?.revokeReason).toBe('left the company');

    expect(await revokeAllowRule(rule.id, '')).toEqual({
      ok: false,
      error: 'No active allow rule with that id.',
    });
  });

  it('refuses a malformed id', async () => {
    const result = await revokeRaw(42, 'x');
    expect(result.ok).toBe(false);
    expect(result.error).toContain("'id'");
  });
});

function flatten(node: unknown): ReactElement[] {
  if (Array.isArray(node)) return node.flatMap(flatten);
  if (node !== null && typeof node === 'object' && 'type' in node) return [node as ReactElement];
  return [];
}

describe('allow rule routes', () => {
  it('hands the list client descriptors, not store rows', async () => {
    await createAllowRule({ kind: 'identity', attribute: 'email', value: EMAIL, reason: 'mine' });
    const element = (await AllowRulesPage({
      searchParams: Promise.resolve({}),
    })) as ReactElement<ComponentProps<typeof AllowRulesClient>>;
    expect(element.type).toBe(AllowRulesClient);
    const [item] = element.props.items;
    expect(item?.matcher).toEqual({ kind: 'identity', attribute: 'email', keyVersion: 1 });
    expect(JSON.stringify(element.props)).not.toContain(EMAIL);
  });

  it('includes revoked rules only with ?all=1', async () => {
    await createAllowRule({ kind: 'email-domain', domain: 'example.com', reason: 'mine' });
    const [rule] = await rules();
    if (rule === undefined) throw new Error('no rule written');
    await revokeAllowRule(rule.id, 'done');

    const active = (await AllowRulesPage({
      searchParams: Promise.resolve({}),
    })) as ReactElement<ComponentProps<typeof AllowRulesClient>>;
    const all = (await AllowRulesPage({
      searchParams: Promise.resolve({ all: '1' }),
    })) as ReactElement<ComponentProps<typeof AllowRulesClient>>;
    expect(active.props.items).toHaveLength(0);
    expect(all.props.items).toHaveLength(1);
  });

  it('the detail route finds a rule by id prefix and passes its recent matches', async () => {
    await createAllowRule({ kind: 'email-domain', domain: 'example.com', reason: 'mine' });
    const [rule] = await rules();
    if (rule === undefined) throw new Error('no rule written');

    const store = openLocalDatabase(dir);
    try {
      store.exceptedHits.insert(
        {
          id: 'hit-1',
          exceptionId: rule.id,
          eventId: 'event-1',
          ruleId: 'core-pii/email',
          category: 'pii',
          severity: 'medium',
          span: { start: 0, end: 17 },
          maskedMatch: 'b**@example.com',
          line: 4,
          detectedAt: new Date().toISOString(),
        },
        'event-1',
      );
    } finally {
      store.close();
    }

    const element = (await AllowRuleDetailPage({
      params: Promise.resolve({ id: rule.id.slice(0, 8) }),
    })) as ReactElement<{ children?: unknown }>;
    const found = flatten(element.props.children).find(
      (child) => child.type === AllowRuleDetailClient,
    ) as ReactElement<ComponentProps<typeof AllowRuleDetailClient>> | undefined;
    expect(found).toBeDefined();
    expect(found?.props.rule.id).toBe(rule.id);
    expect(found?.props.hits?.map((h) => h.maskedMatch)).toEqual(['b**@example.com']);
    const sent = JSON.stringify(found?.props.hits);
    expect(sent).not.toContain('eventId');
    expect(sent).not.toContain('findingKey');
  });
});
