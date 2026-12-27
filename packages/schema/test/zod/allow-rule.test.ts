import { describe, expect, it } from 'vitest';

import { capturedValueCandidates, identityCanonicalValue } from '../../src/grant-value.ts';
import type { AllowRuleMatcher } from '../../src/zod/allow-rule.ts';
import {
  AllowRule,
  allowRuleCoveredRuleIds,
  allowRuleRefusal,
  describeAllowRule,
  freeTextIdentityProblem,
  isFreeMailDomain,
  normalizeEmailDomain,
  toAllowRuleDescriptor,
} from '../../src/zod/allow-rule.ts';

const FP = 'a'.repeat(64);
// Built from parts so no phone number or JSON name label sits in this file as a literal.
const PHONE = ['+1 (41', '5) 555', '-0100'].join('');
const FULL_NAME = ['"full', '_name": "'].join('');

const identity: AllowRuleMatcher = {
  kind: 'identity',
  attribute: 'phone',
  fingerprints: [
    { ruleId: 'core-pii/phone-us', valueFingerprint: FP },
    { ruleId: 'core-pii/phone-intl', valueFingerprint: FP },
  ],
  keyVersion: 1,
};

function row(matcher: AllowRuleMatcher, conditions: { repo?: string } | null = null) {
  return {
    id: '7d9f7a4e-1111-4222-8333-444455556666',
    matcher,
    label: 'x',
    justification: 'mine',
    conditions,
    useCount: 0,
    lastUsedAt: null,
    createdBy: 'me',
    createdVia: 'cli' as const,
    createdAt: '2026-11-30T00:00:00.000Z',
    updatedAt: '2026-11-30T00:00:00.000Z',
    revokedAt: null,
    revokedBy: null,
    revokeReason: null,
  };
}

describe('allow rule guardrails', () => {
  it('refuses a public mailbox domain and its subdomains', () => {
    for (const domain of [
      'gmail.com',
      'outlook.com',
      'mail.yahoo.com',
      'comcast.net',
      'orange.fr',
    ]) {
      expect(allowRuleRefusal({ kind: 'email-domain', domain }, null)).toMatch(
        /public mailbox provider/,
      );
    }
    expect(allowRuleRefusal({ kind: 'email-domain', domain: 'example.com' }, null)).toBeNull();
  });

  it('refuses a domain that is not lowercase or not a domain', () => {
    expect(allowRuleRefusal({ kind: 'email-domain', domain: 'Example.com' }, null)).toMatch(
      /lowercase/,
    );
    expect(allowRuleRefusal({ kind: 'email-domain', domain: 'localhost' }, null)).toMatch(
      /not a domain/,
    );
  });

  it('accepts a domain at the length limits and refuses one past them', () => {
    const label63 = 'a'.repeat(63);
    // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253, the longest name DNS allows.
    const longest = [label63, label63, label63, 'c'.repeat(61)].join('.');
    expect(longest).toHaveLength(253);
    expect(allowRuleRefusal({ kind: 'email-domain', domain: longest }, null)).toBeNull();
    expect(allowRuleRefusal({ kind: 'email-domain', domain: `${longest}c` }, null)).toMatch(
      /not a domain/,
    );
    expect(allowRuleRefusal({ kind: 'email-domain', domain: `${label63}.com` }, null)).toBeNull();
    expect(
      allowRuleRefusal({ kind: 'email-domain', domain: `${'a'.repeat(64)}.com` }, null),
    ).toMatch(/not a domain/);
  });

  it('refuses a domain with a misplaced hyphen, an empty label or a bad tld', () => {
    for (const domain of ['a-b.com', 'a1.com', 'a.b.example.com', 'a.io']) {
      expect(allowRuleRefusal({ kind: 'email-domain', domain }, null)).toBeNull();
    }
    for (const domain of [
      '-a.com',
      'a-.com',
      'a..com',
      '.com',
      'a_b.com',
      'a.c',
      'a.c1',
      'a.com-',
    ]) {
      expect(allowRuleRefusal({ kind: 'email-domain', domain }, null)).toMatch(/not a domain/);
    }
  });

  it('refuses a secrets path rule without a repository, and allows it with one', () => {
    const matcher: AllowRuleMatcher = { kind: 'path', glob: 'test/fixtures/', category: 'secret' };
    expect(allowRuleRefusal(matcher, null)).toMatch(/limited to one repository/);
    expect(allowRuleRefusal(matcher, { repo: 'github.com/acme/payments-api' })).toBeNull();
    expect(allowRuleRefusal(matcher, { repo: 'payments-api' })).toMatch(/host\/owner\/name/);
    expect(allowRuleRefusal({ ...matcher, category: 'pii' }, null)).toBeNull();
  });

  it('refuses a glob that matches every file', () => {
    for (const glob of [
      '**',
      '**/*',
      '*',
      '**/**',
      '**/*.*',
      '***',
      '/',
      '*/',
      '**/',
      '?*',
      '**/*.ts',
    ]) {
      expect(
        allowRuleRefusal({ kind: 'path', glob, category: 'pii' }, { repo: 'github.com/a/r' }),
      ).toMatch(/every file/);
    }
  });

  it('accepts a glob that names a folder or file', () => {
    for (const glob of ['fixtures/', '**/testdata/**', '*.fixture.json', '/abs/only/**']) {
      expect(allowRuleRefusal({ kind: 'path', glob, category: 'pii' }, null)).toBeNull();
    }
  });

  it('refuses a glob with a parent part or a backslash', () => {
    for (const glob of ['fixtures/../src/', 'fixtures\\\\x']) {
      expect(allowRuleRefusal({ kind: 'path', glob, category: 'pii' }, null)).toMatch(
        /without any/,
      );
    }
  });

  it('refuses a registry suffix and a mailbox provider under any country', () => {
    for (const domain of ['co.uk', 'com.au']) {
      expect(allowRuleRefusal({ kind: 'email-domain', domain }, null)).toMatch(/shared by many/);
    }
    for (const domain of ['yahoo.co.uk', 'hotmail.fr', 'mail.yahoo.co.jp']) {
      expect(allowRuleRefusal({ kind: 'email-domain', domain }, null)).toMatch(/public mailbox/);
    }
    for (const domain of ['acme.co.uk', 'acme.fr']) {
      expect(allowRuleRefusal({ kind: 'email-domain', domain }, null)).toBeNull();
    }
  });

  it('asks for a full name and address', () => {
    expect(freeTextIdentityProblem('name', 'Jane')).not.toBeNull();
    expect(freeTextIdentityProblem('name', '..')).not.toBeNull();
    expect(freeTextIdentityProblem('name', 'Jane Doe')).toBeNull();
    expect(freeTextIdentityProblem('address', 'one two')).not.toBeNull();
  });

  it('refuses an identity fingerprint for a rule its attribute does not cover', () => {
    expect(
      allowRuleRefusal(
        { ...identity, fingerprints: [{ ruleId: 'secrets/aws-access-key', valueFingerprint: FP }] },
        null,
      ),
    ).toMatch(/cannot cover/);
  });

  it('the schema rejects a row the guardrails refuse', () => {
    expect(AllowRule.safeParse(row({ kind: 'email-domain', domain: 'gmail.com' })).success).toBe(
      false,
    );
    expect(AllowRule.safeParse(row(identity)).success).toBe(true);
  });

  it('rejects an unknown matcher field rather than dropping it', () => {
    const widened = { kind: 'email-domain', domain: 'example.com', exceptSubdomains: true };
    expect(AllowRule.safeParse(row(widened as unknown as AllowRuleMatcher)).success).toBe(false);
  });
});

describe('allow rule helpers', () => {
  it('normalizes a domain and spots free-mail ones', () => {
    expect(normalizeEmailDomain(' @Example.COM. ')).toBe('example.com');
    expect(normalizeEmailDomain('@@example.com...')).toBe('example.com');
    expect(normalizeEmailDomain('a..b')).toBe('a..b');
    expect(normalizeEmailDomain('...')).toBe('');
    expect(isFreeMailDomain('googlemail.com')).toBe(true);
    expect(isFreeMailDomain('example.com')).toBe(false);
  });

  it('the descriptor carries no fingerprint', () => {
    const descriptor = toAllowRuleDescriptor(AllowRule.parse(row(identity)));
    expect(JSON.stringify(descriptor)).not.toContain(FP);
    expect(descriptor.matcher).toEqual({ kind: 'identity', attribute: 'phone', keyVersion: 1 });
  });

  it('names the rules a rule can let through', () => {
    const rules = [
      { id: 'core-pii/email', category: 'pii' },
      { id: 'core-pii/ssn', category: 'pii' },
      { id: 'secrets/aws-access-key', category: 'secret' },
    ];
    expect(allowRuleCoveredRuleIds(identity)).toEqual(['core-pii/phone-us', 'core-pii/phone-intl']);
    expect(allowRuleCoveredRuleIds({ kind: 'email-domain', domain: 'example.com' })).toEqual([
      'core-pii/email',
    ]);
    expect(allowRuleCoveredRuleIds({ kind: 'path', glob: 'x/', category: 'pii' }, rules)).toEqual([
      'core-pii/email',
      'core-pii/ssn',
    ]);
    expect(
      allowRuleCoveredRuleIds({
        kind: 'path',
        glob: 'x/',
        category: 'pii',
        ruleId: 'core-pii/ssn',
      }),
    ).toEqual(['core-pii/ssn']);
  });

  it('describes each kind', () => {
    expect(
      describeAllowRule({
        matcher: { kind: 'email-domain', domain: 'example.com' },
        label: 'example.com',
      }),
    ).toBe('email addresses at example.com and its subdomains');
    expect(describeAllowRule({ matcher: identity, label: '41****00' })).toBe('your phone 41****00');
  });
});

describe('identity values', () => {
  it('a name or address compares without case, punctuation or extra spaces', () => {
    expect(identityCanonicalValue('core-pii/name', '  Jane   Q. Doe ')).toBe('jane q doe');
    expect(identityCanonicalValue('core-pii/home-address', '12 High St, Springfield')).toBe(
      identityCanonicalValue('core-pii/home-address', '12 high st springfield'),
    );
  });

  it('email and phone keep their grant forms', () => {
    expect(identityCanonicalValue('core-pii/phone-us', PHONE)).toBe('4155550100');
    expect(identityCanonicalValue('core-pii/phone-intl', PHONE)).toBe('14155550100');
  });

  it('captures the words after a keyword, shortest first, up to the line end or a quote', () => {
    const text = 'Hello. My name is Jane Doe and I write code\nnext line';
    const end = text.indexOf('My name is') + 'My name is'.length;
    const candidates = capturedValueCandidates('core-pii/name', text, end);
    expect(candidates[0]).toBe('Jane');
    expect(candidates[1]).toBe('Jane Doe');
    expect(candidates.at(-1)).toBe('Jane Doe and I write code');

    const json = `{${FULL_NAME}Jane Doe", "x": 1}`;
    const jsonEnd = json.indexOf(FULL_NAME) + FULL_NAME.length;
    expect(capturedValueCandidates('core-pii/name', json, jsonEnd)).toEqual(['Jane', 'Jane Doe']);
  });

  it('captures nothing for a rule whose match is the value', () => {
    expect(capturedValueCandidates('core-pii/email', 'x', 0)).toEqual([]);
  });
});
