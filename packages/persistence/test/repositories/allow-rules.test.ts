import type { AllowRuleInput } from '@akasecurity/schema';
import { beforeEach, describe, expect, it } from 'vitest';

import type { LocalDatabase } from '../../src/database.ts';
import {
  AllowRuleRefusedError,
  AmbiguousAllowRuleIdError,
  DuplicateAllowRuleError,
} from '../../src/repositories/allow-rules.ts';
import { corpusConnection } from '../helpers/corpus.ts';
import { useTempStore } from '../helpers/temp-store.ts';

const store = useTempStore('aka-allow-rules-', { migrated: true });
let db: LocalDatabase;

beforeEach(() => {
  db = store.open();
});

const FP = 'b'.repeat(64);

function domainRule(domain = 'example.com', repo?: string): AllowRuleInput {
  return {
    matcher: { kind: 'email-domain', domain },
    label: domain,
    justification: 'our domain',
    conditions: repo === undefined ? null : { repo },
    createdBy: 'me',
    createdVia: 'cli',
  };
}

function identityRule(keyVersion: number): AllowRuleInput {
  return {
    matcher: {
      kind: 'identity',
      attribute: 'email',
      fingerprints: [{ ruleId: 'core-pii/email', valueFingerprint: FP }],
      keyVersion,
    },
    label: 'al***om',
    justification: 'my own email',
    conditions: null,
    createdBy: 'me',
    createdVia: 'cli-init',
  };
}

describe('SqliteAllowRulesRepository', () => {
  it('creates, lists and finds a rule by id prefix', async () => {
    const created = await db.allowRules.create(domainRule());
    expect(created.useCount).toBe(0);
    expect(created.revokedAt).toBeNull();
    expect(await db.allowRules.list()).toEqual([created]);
    expect(await db.allowRules.getByIdPrefix(created.id.slice(0, 8))).toEqual(created);
    expect(await db.allowRules.getByIdPrefix('zzzz')).toBeUndefined();
  });

  it('refuses what the guardrails refuse, writing nothing', async () => {
    await expect(db.allowRules.create(domainRule('gmail.com'))).rejects.toBeInstanceOf(
      AllowRuleRefusedError,
    );
    await expect(
      db.allowRules.create({
        ...domainRule(),
        matcher: { kind: 'path', glob: 'fixtures/', category: 'secret' },
      }),
    ).rejects.toThrow(/limited to one repository/);
    expect(await db.allowRules.list({ includeRevoked: true })).toHaveLength(0);
  });

  it('refuses a second active rule for the same thing in the same place', async () => {
    const first = await db.allowRules.create(domainRule());
    await expect(db.allowRules.create(domainRule())).rejects.toBeInstanceOf(
      DuplicateAllowRuleError,
    );
    // A different place is a different rule.
    await db.allowRules.create(domainRule('example.com', 'github.com/acme/payments-api'));
    // Revoking frees the slot.
    await db.allowRules.revoke(first.id, 'me', 'done');
    await db.allowRules.create(domainRule());
    expect(await db.allowRules.list()).toHaveLength(2);
  });

  it.each([undefined, 'github.com/acme/payments-api'])(
    'holds one active row when another process writes the same rule after the check (%s)',
    async (repo) => {
      const first = await db.allowRules.create(domainRule('example.com', repo));
      const conn = corpusConnection(db);
      const copy = () =>
        conn
          .prepare(
            `INSERT INTO allow_rules SELECT 'other-' || id, kind, matcher, label, justification, conditions,
               use_count, last_used_at, created_by, created_via, created_at, updated_at, revoked_at,
               revoked_by, revoke_reason FROM allow_rules WHERE id = ?`,
          )
          .run(first.id);
      expect(copy).toThrow(/UNIQUE/);
      await db.allowRules.revoke(first.id, 'me');
      // A revoked row holds no slot.
      await db.allowRules.create(domainRule('example.com', repo));
    },
  );

  it('revokes once, keeps the row, and leaves it out of the active list', async () => {
    const rule = await db.allowRules.create(domainRule());
    expect(await db.allowRules.revoke(rule.id, 'me', 'moved on')).toBe(true);
    expect(await db.allowRules.revoke(rule.id, 'me')).toBe(false);
    expect(await db.allowRules.list()).toHaveLength(0);
    const [kept] = await db.allowRules.list({ includeRevoked: true });
    expect(kept?.revokedBy).toBe('me');
    expect(kept?.revokeReason).toBe('moved on');
  });

  it('ships active rules, and an identity rule only under its own key version', async () => {
    const domain = await db.allowRules.create(domainRule());
    const identity = await db.allowRules.create(identityRule(2));
    const ids = (entries: { id: string }[]) => entries.map((entry) => entry.id).sort();
    expect(ids(await db.allowRules.activeBundleEntries(2))).toEqual(
      [domain.id, identity.id].sort(),
    );
    expect(ids(await db.allowRules.activeBundleEntries(3))).toEqual([domain.id]);
    expect(ids(await db.allowRules.activeBundleEntries(null))).toEqual([domain.id]);
  });

  it('counts uses on active rules only', async () => {
    const rule = await db.allowRules.create(domainRule());
    await db.allowRules.recordUse([rule.id, rule.id]);
    expect((await db.allowRules.list())[0]?.useCount).toBe(1);
    await db.allowRules.revoke(rule.id, 'me');
    await db.allowRules.recordUse([rule.id]);
    expect((await db.allowRules.list({ includeRevoked: true }))[0]?.useCount).toBe(1);
  });

  it('skips a row whose matcher no longer parses, rather than widening it', async () => {
    const rule = await db.allowRules.create(domainRule());
    corpusConnection(db)
      .prepare('UPDATE allow_rules SET matcher = ? WHERE id = ?')
      .run('{"kind":"email-domain","domain":"example.com","anything":true}', rule.id);
    expect(await db.allowRules.list()).toHaveLength(0);
    expect(await db.allowRules.activeBundleEntries(1)).toHaveLength(0);
  });

  it('names the rules the active rules cover', async () => {
    await db.allowRules.create(domainRule());
    await db.allowRules.create({
      ...domainRule(),
      matcher: { kind: 'path', glob: 'fixtures/', category: 'pii' },
      label: 'fixtures/',
    });
    expect(
      db.allowRules.coveredRuleIds([
        { id: 'core-pii/ssn', category: 'pii' },
        { id: 'secrets/aws-access-key', category: 'secret' },
      ]),
    ).toEqual(expect.arrayContaining(['core-pii/email', 'core-pii/ssn']));
  });

  it('reports an ambiguous id prefix', async () => {
    const a = await db.allowRules.create(domainRule());
    const b = await db.allowRules.create(domainRule('example.org'));
    const conn = corpusConnection(db);
    conn
      .prepare('UPDATE allow_rules SET id = ? WHERE id = ?')
      .run('abcdef01-1111-4222-8333-444455556666', a.id);
    conn
      .prepare('UPDATE allow_rules SET id = ? WHERE id = ?')
      .run('abcdef02-1111-4222-8333-444455556666', b.id);
    await expect(db.allowRules.getByIdPrefix('abcdef0')).rejects.toBeInstanceOf(
      AmbiguousAllowRuleIdError,
    );
    expect((await db.allowRules.getByIdPrefix('abcdef02'))?.label).toBe('example.org');
    await expect(db.allowRules.getByIdPrefix('')).resolves.toBeUndefined();
  });
});
