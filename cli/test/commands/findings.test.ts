import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { applyOnboarding, dataDir, openLocalDatabase } from '@akasecurity/persistence';
import { bundledDetections } from '@akasecurity/plugin-sdk';
import type { Rule } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { runFindings, staleRuleScopes } from '../../src/commands/findings.ts';
import type { Prompter } from '../../src/lib/prompter.ts';

const RULE_ID = 'core-code-context/file-path';

let base: string;

function recorder(): Prompter & { output: () => string; errors: () => string } {
  const out: string[] = [];
  const err: string[] = [];
  const unscripted = (): Promise<string> => Promise.reject(new Error('unscripted prompt'));
  return {
    output: () => out.join(''),
    errors: () => err.join(''),
    out: (text) => {
      out.push(text);
    },
    err: (text) => {
      err.push(text);
    },
    isInteractive: true,
    ask: unscripted,
    askHidden: unscripted,
    readAllStdin: () => Promise.resolve(''),
  };
}

function bundledRule(id: string): Rule {
  const rule = bundledDetections()
    .flatMap((pack) => pack.rules)
    .find((r) => r.id === id);
  if (!rule) throw new Error(`no bundled rule ${id}`);
  return rule;
}

function scopedRule(): Rule {
  return { ...bundledRule(RULE_ID), appliesTo: { eventKinds: ['code_change'] } };
}

function seedFolderScan(filePath: string): void {
  const db = openLocalDatabase(dataDir(base));
  try {
    db.recordCapture(
      {
        id: filePath,
        sourceTool: 'cli',
        kind: 'code_change',
        occurredAt: new Date().toISOString(),
        contentHash: filePath,
        content: 'body',
        metadata: { filePath },
      },
      [
        {
          id: `f-${filePath}`,
          eventId: filePath,
          ruleId: RULE_ID,
          category: 'code_context',
          severity: 'low',
          span: { start: 0, end: 1 },
          maskedMatch: 'm***',
          actionTaken: 'log',
          confidence: 0.9,
          findingKey: filePath,
        },
      ],
    );
  } finally {
    db.close();
  }
}

async function findingCount(): Promise<number> {
  const db = openLocalDatabase(dataDir(base));
  try {
    return (await db.findings.healthSummary()).findings;
  } finally {
    db.close();
  }
}

function run(args: string[]): ReturnType<typeof recorder> {
  const io = recorder();
  runFindings([...args, '--home', base], io, {
    rules: [scopedRule()],
    home: '/Users/jane',
    managed: null,
  });
  return io;
}

describe('aka findings prune', () => {
  beforeEach(() => {
    base = mkdtempSync(join(tmpdir(), 'aka-findings-'));
  });
  afterEach(() => {
    removeTree(base);
    process.exitCode = undefined;
  });

  it.each([[['prune']], [['prune', '--dry-run']]])(
    '%j reports and changes nothing',
    async (args) => {
      seedFolderScan('/Users/jane/app/a.ts');
      const io = run(args);
      expect(io.output()).toContain('Would delete 1 finding:');
      expect(io.output()).toContain('--apply');
      expect(await findingCount()).toBe(1);
    },
  );

  it('--apply deletes', async () => {
    seedFolderScan('/Users/jane/app/a.ts');
    seedFolderScan('/Users/jane/Library/b.ts');
    expect(run(['prune', '--apply']).output()).toContain(
      'Deleted 2 findings and 2 empty scan events.',
    );
    expect(await findingCount()).toBe(0);
    expect(run(['prune', '--apply']).output()).toContain('No findings to delete.');
  });

  it.each([
    [[]],
    [['list']],
    [['prune', 'extra']],
    [['prune', '--apply', '--dry-run']],
    [['prune', '--bogus']],
  ])('refuses %j without touching the store', async (args) => {
    seedFolderScan('/Users/jane/app/a.ts');
    expect(run(args).errors()).toContain('Usage: aka findings prune');
    expect(process.exitCode).toBe(1);
    expect(await findingCount()).toBe(1);
  });

  it('warns on an attached machine only', () => {
    seedFolderScan('/Users/jane/app/a.ts');
    expect(run(['prune']).output()).not.toContain('This machine is attached');
    applyOnboarding(
      {
        runMode: 'attached',
        controlPlane: {
          endpoint: 'https://plane.example.test',
          attachedAt: '2026-08-01T00:00:00.000Z',
        },
      },
      base,
      null,
    );
    expect(run(['prune']).output()).toContain('This machine is attached');
  });

  it('takes a scope only from a listed rule that limits its kinds', () => {
    const unlimited: Rule = { ...bundledRule(RULE_ID), appliesTo: undefined };
    const unlisted: Rule = { ...scopedRule(), id: 'core-code-context/feature-flag' };
    expect(staleRuleScopes([unlimited, unlisted])).toEqual([]);
    expect(staleRuleScopes([scopedRule()])).toEqual([
      { ruleId: RULE_ID, eventKinds: ['code_change'] },
    ]);
  });

  it.each(['file-path', 'localhost-ref', 'internal-domain', 'db-table-name'])(
    'names a bundled rule: %s',
    (name) => {
      expect(bundledRule(`core-code-context/${name}`).id).toBe(`core-code-context/${name}`);
    },
  );
});
