import type { AllowRule, AllowRuleDescriptor, ExceptedHit } from '@akasecurity/schema';
import { toAllowRuleDescriptor } from '@akasecurity/schema';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { AddAllowRuleForm } from '../../src/allow-rules/AddAllowRuleForm.tsx';
import { AllowRuleDetailView } from '../../src/allow-rules/AllowRuleDetailView.tsx';
import { AllowRulesTableView } from '../../src/allow-rules/AllowRulesTableView.tsx';
import { allowRuleState } from '../../src/allow-rules/meta.ts';

const RENDERED_AT = Date.parse('2026-07-05T00:00:00.000Z');
const FINGERPRINT = 'b'.repeat(64);
const MASKED_EMAIL = ['a****', String.fromCharCode(64), 'example.com'].join('');

// Built as a full store row and projected, as a server boundary does.
function rule(overrides: Partial<AllowRule>): AllowRuleDescriptor {
  return toAllowRuleDescriptor({
    id: '3c2b1a00-1111-4222-8333-444455556666',
    matcher: {
      kind: 'identity',
      attribute: 'email',
      fingerprints: [{ ruleId: 'core-pii/email', valueFingerprint: FINGERPRINT }],
      keyVersion: 2,
    },
    label: MASKED_EMAIL,
    justification: 'my own address',
    conditions: null,
    useCount: 3,
    lastUsedAt: '2026-07-04T23:00:00.000Z',
    createdBy: 'tester',
    createdVia: 'web',
    createdAt: '2026-07-04T00:00:00.000Z',
    updatedAt: '2026-07-04T00:00:00.000Z',
    revokedAt: null,
    revokedBy: null,
    revokeReason: null,
    ...overrides,
  });
}

const domainRule = (): AllowRuleDescriptor =>
  rule({
    id: '4d3c2b11-1111-4222-8333-444455556666',
    matcher: { kind: 'email-domain', domain: 'example.com' },
    label: 'example.com',
  });

const pathRule = (): AllowRuleDescriptor =>
  rule({
    id: '5e4d3c22-1111-4222-8333-444455556666',
    matcher: { kind: 'path', glob: 'test/fixtures/**', category: 'secret' },
    label: 'test/fixtures/**',
    conditions: { repo: 'acme/app' },
  });

const noop = (): void => undefined;

describe('AllowRulesTableView', () => {
  it('lists each kind with what it lets through and where it applies', () => {
    const html = renderToStaticMarkup(
      <AllowRulesTableView
        items={[rule({}), domainRule(), pathRule()]}
        includeRevoked={false}
        onSelect={noop}
        renderedAt={RENDERED_AT}
      />,
    );
    expect(html).toContain('Me');
    expect(html).toContain(`your email ${MASKED_EMAIL}`);
    expect(html).toContain('email addresses at example.com');
    expect(html).toContain('secret detections in test/fixtures/**');
    expect(html).toContain('only in repo acme/app');
    expect(html).toContain('anywhere');
    expect(html).toContain('active');
  });

  it('never renders a fingerprint', () => {
    const html = renderToStaticMarkup(
      <AllowRulesTableView
        items={[rule({})]}
        includeRevoked={false}
        onSelect={noop}
        renderedAt={RENDERED_AT}
      />,
    );
    expect(html).not.toContain(FINGERPRINT);
  });

  it('marks a revoked rule', () => {
    const html = renderToStaticMarkup(
      <AllowRulesTableView
        items={[rule({ revokedAt: '2026-07-04T12:00:00.000Z', revokedBy: 'tester' })]}
        includeRevoked
        onSelect={noop}
        renderedAt={RENDERED_AT}
      />,
    );
    expect(html).toContain('revoked');
  });

  it('words the empty state by whether revoked rules are included', () => {
    const active = renderToStaticMarkup(
      <AllowRulesTableView items={[]} includeRevoked={false} onSelect={noop} renderedAt={0} />,
    );
    const all = renderToStaticMarkup(
      <AllowRulesTableView items={[]} includeRevoked onSelect={noop} renderedAt={0} />,
    );
    expect(active).toContain('No active allow rules');
    expect(all).toContain('No allow rules have ever been written');
  });
});

describe('AllowRuleDetailView', () => {
  const hit: ExceptedHit = {
    id: 'hit-1',
    exceptionId: '3c2b1a00-1111-4222-8333-444455556666',
    eventId: 'event-1',
    ruleId: 'core-pii/email',
    category: 'pii',
    severity: 'medium',
    span: { start: 4, end: 21 },
    maskedMatch: MASKED_EMAIL,
    line: 7,
    detectedAt: '2026-07-04T23:00:00.000Z',
  };

  it('shows the identity fields with the masked value and no fingerprint', () => {
    const html = renderToStaticMarkup(
      <AllowRuleDetailView rule={rule({})} renderedAt={RENDERED_AT} />,
    );
    expect(html).toContain('Email address');
    expect(html).toContain(MASKED_EMAIL);
    expect(html).toContain('my own address');
    expect(html).toContain('Dashboard');
    expect(html).not.toContain(FINGERPRINT);
  });

  it('shows a path rule glob, category and the repository it is limited to', () => {
    const html = renderToStaticMarkup(
      <AllowRuleDetailView rule={pathRule()} renderedAt={RENDERED_AT} />,
    );
    expect(html).toContain('test/fixtures/**');
    expect(html).toContain('every rule in the category');
    expect(html).toContain('only in repo acme/app');
  });

  it('lists the recent matches and says they are not counted', () => {
    const html = renderToStaticMarkup(
      <AllowRuleDetailView rule={rule({})} hits={[hit]} renderedAt={RENDERED_AT} />,
    );
    expect(html).toContain('Recent matches');
    expect(html).toContain('not counted as findings');
    expect(html).toContain('line 7');
  });

  it('renders no matches section without hits', () => {
    const html = renderToStaticMarkup(
      <AllowRuleDetailView rule={rule({})} renderedAt={RENDERED_AT} />,
    );
    expect(html).not.toContain('Recent matches');
  });

  it('offers the revoke form only while the rule is active', () => {
    const active = renderToStaticMarkup(
      <AllowRuleDetailView rule={rule({})} onRevoke={noop} renderedAt={RENDERED_AT} />,
    );
    const revoked = renderToStaticMarkup(
      <AllowRuleDetailView
        rule={rule({
          revokedAt: '2026-07-04T12:00:00.000Z',
          revokedBy: 'tester',
          revokeReason: 'moved on',
        })}
        onRevoke={noop}
        renderedAt={RENDERED_AT}
      />,
    );
    expect(active).toContain('Revoke this rule');
    expect(revoked).not.toContain('Revoke this rule');
    expect(revoked).toContain('moved on');
  });

  it('shows the error it is given', () => {
    const html = renderToStaticMarkup(
      <AllowRuleDetailView
        rule={rule({})}
        onRevoke={noop}
        error="No active allow rule with that id."
        renderedAt={RENDERED_AT}
      />,
    );
    expect(html).toContain('No active allow rule with that id.');
  });
});

describe('AddAllowRuleForm', () => {
  it('opens on the identity kind with a masked value input', () => {
    const html = renderToStaticMarkup(<AddAllowRuleForm onSubmit={noop} />);
    expect(html).toContain('Email domain');
    expect(html).toContain('Path');
    expect(html).toContain('type="password"');
    expect(html).toContain('Only in repository (optional)');
    expect(html).toContain('Reason (required');
  });

  it('shows the refusal the server returned', () => {
    const html = renderToStaticMarkup(
      <AddAllowRuleForm
        onSubmit={noop}
        error="A path rule for secrets must be limited to one repository."
      />,
    );
    expect(html).toContain('A path rule for secrets must be limited to one repository.');
  });
});

describe('allowRuleState', () => {
  it('reads active until revoked', () => {
    expect(allowRuleState({ revokedAt: null })).toBe('active');
    expect(allowRuleState({ revokedAt: '2026-07-04T12:00:00.000Z' })).toBe('revoked');
  });
});
