import { mkdirSync, mkdtempSync, realpathSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';

import {
  applyOnboarding,
  dataDir,
  openLocalDatabase,
  SqliteStaleFindingsRepository,
} from '@akasecurity/persistence';
import { bundledDetections } from '@akasecurity/plugin-sdk';
import type { Rule } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { runFindings, staleRuleScopes } from '../../src/commands/findings.ts';
import type { Prompter } from '../../src/lib/prompter.ts';

const RULE_ID = 'core-code-context/file-path';

let base: string;

function recorder({
  answer,
  interactive = true,
}: { answer?: string; interactive?: boolean } = {}): Prompter & {
  output: () => string;
  errors: () => string;
  asked: string[];
} {
  const asked: string[] = [];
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
    asked,
    isInteractive: interactive,
    ask: (question) => {
      asked.push(question);
      return answer === undefined ? unscripted() : Promise.resolve(answer);
    },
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

function seedFolderScan(filePath: string, ruleId = RULE_ID): void {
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
          ruleId,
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

async function run(
  args: string[],
  opts: { answer?: string; interactive?: boolean; home?: string } = {},
): Promise<ReturnType<typeof recorder>> {
  const io = recorder(opts);
  await runFindings([...args, '--home', base], io, {
    rules: [scopedRule()],
    home: opts.home ?? '/Users/jane',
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
      const io = await run(args);
      expect(io.output()).toContain('Would delete 1 finding:');
      expect(io.output()).toContain('--apply');
      expect(await findingCount()).toBe(1);
    },
  );

  it('--apply deletes', async () => {
    seedFolderScan('/Users/jane/app/a.ts');
    seedFolderScan('/Users/jane/Library/b.ts');
    expect((await run(['prune', '--apply', '--yes'])).output()).toContain(
      'Deleted 2 findings and 2 empty scan events.',
    );
    expect(await findingCount()).toBe(0);
    expect((await run(['prune', '--apply', '--yes'])).output()).toContain('No findings to delete.');
  });

  it('leaves skipped directories alone unless asked', async () => {
    seedFolderScan('/Users/jane/Library/b.ts', 'other/rule');
    expect((await run(['prune'])).output()).toContain('No findings to delete.');
    expect((await run(['prune', '--apply', '--yes'])).output()).toContain('No findings to delete.');
    expect(await findingCount()).toBe(1);

    const report = (await run(['prune', '--skipped-dirs'])).output();
    expect(report).toContain('1 in directories a home or repository scan skips');
    expect(report).toContain('a scan aimed inside one');
    expect(await findingCount()).toBe(1);
    expect((await run(['prune', '--skipped-dirs', '--apply', '--yes'])).output()).toContain(
      'Deleted 1 finding',
    );
    expect(await findingCount()).toBe(0);
  });

  it('keeps a named directory, as spelled and as it is on disk', async () => {
    const worktrees = join(realpathSync.native(base), '.claude', 'worktrees');
    const scanned = join(worktrees, 'x');
    const link = join(worktrees, 'link');
    mkdirSync(scanned, { recursive: true });
    symlinkSync(scanned, link, 'junction');
    for (const dir of [scanned, link, join(worktrees, 'y')]) {
      seedFolderScan(join(dir, 'a.ts'), 'other/rule');
    }
    const keep = relative(process.cwd(), link);
    expect(
      (await run(['prune', '--skipped-dirs', '--apply', '--yes', '--keep', keep])).output(),
    ).toContain('Deleted 1 finding and');
    expect(await findingCount()).toBe(2);
  });

  it.each(['y', ' YES '])('--apply asks first on a terminal, and deletes on %j', async (answer) => {
    seedFolderScan('/Users/jane/app/a.ts');
    const io = await run(['prune', '--apply'], { answer });
    expect(io.asked).toEqual(['Delete them? This cannot be undone. [y/N]: ']);
    expect(io.output()).toContain('To delete 1 finding:');
    expect(await findingCount()).toBe(0);
  });

  it.each(['', 'n', 'yep'])('--apply deletes nothing on %j', async (answer) => {
    seedFolderScan('/Users/jane/app/a.ts');
    expect((await run(['prune', '--apply'], { answer })).output()).toContain(
      'Nothing was changed.',
    );
    expect(await findingCount()).toBe(1);
  });

  it('asks nothing with --yes, or with nothing to delete', async () => {
    expect((await run(['prune', '--apply'])).asked).toEqual([]);
    seedFolderScan('/Users/jane/app/a.ts');
    expect((await run(['prune', '--apply', '--yes'])).asked).toEqual([]);
    expect(await findingCount()).toBe(0);
  });

  it('refuses --apply off a terminal without --yes', async () => {
    seedFolderScan('/Users/jane/app/a.ts');
    const refused = await run(['prune', '--apply'], { interactive: false });
    expect(refused.errors()).toContain('pass --yes');
    expect(process.exitCode).toBe(1);
    expect(await findingCount()).toBe(1);
    await run(['prune', '--apply', '--yes'], { interactive: false });
    expect(await findingCount()).toBe(0);
  });

  it('expands a leading ~ in --keep against the home', async () => {
    const home = realpathSync.native(base);
    const mine = join(home, 'Library', 'Mine');
    mkdirSync(mine, { recursive: true });
    seedFolderScan(join(mine, 'a.ts'), 'other/rule');
    seedFolderScan(join(home, 'Library', 'Other', 'a.ts'), 'other/rule');
    const args = ['prune', '--skipped-dirs', '--apply', '--yes', '--keep'];
    expect((await run([...args, '~/Library/Mine'], { home })).output()).toContain(
      'Deleted 1 finding and',
    );
    mkdirSync(join(home, 'other'));
    expect((await run([...args, '~other'], { home })).errors()).toContain('does not exist');
    expect((await run([...args, '~'], { home })).output()).toContain('No findings to delete.');
    expect(await findingCount()).toBe(1);
  });

  it.each(['~/nowhere', '~other/x', './nowhere', '/nowhere/at/all'])(
    'refuses --keep %s, which does not exist',
    async (dir) => {
      seedFolderScan('/Users/jane/app/a.ts');
      const io = await run(['prune', '--skipped-dirs', '--apply', '--yes', '--keep', dir]);
      expect(io.errors()).toContain('--keep path does not exist');
      expect(process.exitCode).toBe(1);
      expect(await findingCount()).toBe(1);
    },
  );

  it('says what is already deleted when a later batch fails', async () => {
    seedFolderScan('/Users/jane/app/a.ts');
    const prune = vi
      .spyOn(SqliteStaleFindingsRepository.prototype, 'prune')
      .mockImplementation((_opts, { onBatch } = {}) => {
        onBatch?.({ findings: 9_999, events: 1 });
        onBatch?.({ findings: 10_000, events: 2 });
        onBatch?.({ findings: 10_500, events: 3 });
        throw new Error('disk trouble');
      });
    const io = recorder();
    await expect(
      runFindings(['prune', '--apply', '--yes', '--home', base], io, {
        rules: [scopedRule()],
        home: '/Users/jane',
        managed: null,
      }),
    ).rejects.toThrow('disk trouble');
    prune.mockRestore();
    expect(io.errors()).toBe(
      'Deleted 10000 findings and 2 empty scan events so far.\n' +
        'Stopped early. Deleted 10500 findings and 3 empty scan events, which cannot be undone.\n',
    );
  });

  it.each([
    [[]],
    [['list']],
    [['prune', 'extra']],
    [['prune', '--apply', '--dry-run']],
    [['prune', '--bogus']],
    [['prune', '--yes']],
    [['prune', '--dry-run', '--yes']],
    [['prune', '--keep', '/x']],
    [['prune', '--skipped-dirs', '--keep', '']],
  ])('refuses %j without touching the store', async (args) => {
    seedFolderScan('/Users/jane/app/a.ts');
    expect((await run(args)).errors()).toContain('Usage: aka findings prune');
    expect(process.exitCode).toBe(1);
    expect(await findingCount()).toBe(1);
  });

  it('warns on an attached machine only', async () => {
    seedFolderScan('/Users/jane/app/a.ts');
    expect((await run(['prune'])).output()).not.toContain('This machine is attached');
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
    expect((await run(['prune'])).output()).toContain('This machine is attached');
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
