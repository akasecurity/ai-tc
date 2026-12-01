import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { scan } from '@akasecurity/detections';
import type { AllowRuleBundleEntry } from '@akasecurity/schema';
import { capturedValueCandidates } from '@akasecurity/schema';
import { afterAll, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { matchAllowRules } from '../src/allow-rule-match.ts';
import { identityFingerprint, loadOrCreateFingerprintKey } from '../src/fingerprint.ts';
import { registerBundledPacks } from '../src/rule-packs.ts';

registerBundledPacks();

interface Fixture {
  label: string;
  text: string;
  shouldMatch: boolean;
}

function fixtures(rule: string): Fixture[] {
  const url = new URL(`../../../rules/core-pii/fixtures/${rule}.json`, import.meta.url);
  return JSON.parse(readFileSync(url, 'utf8')) as Fixture[];
}

const dir = mkdtempSync(join(tmpdir(), 'aka-value-capture-'));
const key = loadOrCreateFingerprintKey(dir);

afterAll(() => {
  removeTree(dir);
});

function identity(ruleId: string, value: string): AllowRuleBundleEntry {
  return {
    id: `00000000-0000-4000-8000-${ruleId.length.toString().padStart(12, '0')}`,
    matcher: {
      kind: 'identity',
      attribute: ruleId === 'core-pii/name' ? 'name' : 'address',
      fingerprints: [{ ruleId, valueFingerprint: identityFingerprint(key, ruleId, value) }],
      keyVersion: key.version,
    },
    conditions: null,
  };
}

// Over the rules' own positive fixtures: the keyword match is the label, the
// value is read after it, and an identity rule matches only the person's own.
describe.each([
  { rule: 'name', ruleId: 'core-pii/name', ownWords: 2 },
  { rule: 'home-address', ruleId: 'core-pii/home-address', ownWords: Infinity },
])('value capture over the $rule fixtures', ({ rule, ruleId, ownWords }) => {
  const positives = fixtures(rule).filter((f) => f.shouldMatch);

  it('has positive fixtures to measure', () => {
    expect(positives.length).toBeGreaterThanOrEqual(2);
  });

  it.each(positives.map((f) => [f.label, f] as const))(
    '%s: captures a value, excepts it for its owner, and for nobody else',
    (_label, fixture) => {
      const findings = scan(fixture.text).filter((m) => m.ruleId === ruleId);
      expect(findings.length).toBeGreaterThan(0);
      for (const finding of findings) {
        const candidates = capturedValueCandidates(ruleId, fixture.text, finding.span.end);
        expect(candidates.length).toBeGreaterThan(0);
        const own = candidates[Math.min(ownWords, candidates.length) - 1] ?? '';

        const mine = matchAllowRules(
          [finding],
          [identity(ruleId, own.toUpperCase())],
          {},
          fixture.text,
          key,
        );
        expect(mine.size).toBe(1);

        const stranger = matchAllowRules(
          [finding],
          [identity(ruleId, 'Somebody Else Entirely')],
          {},
          fixture.text,
          key,
        );
        expect(stranger.size).toBe(0);
      }
    },
  );
});
