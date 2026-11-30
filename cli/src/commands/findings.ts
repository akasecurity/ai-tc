import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';

import type { RuleKindScope } from '@akasecurity/persistence';
import { openLocalDatabase, readEffectiveSettings } from '@akasecurity/persistence';
import { syncLaneRetentionFor } from '@akasecurity/plugin-runtime';
import { bundledDetections, dataDir } from '@akasecurity/plugin-sdk';
import type { ManagedSettings, Rule } from '@akasecurity/schema';
import { isAttached } from '@akasecurity/schema';

import { HOME_OPTION, homeBase } from '../lib/args.ts';
import type { Prompter } from '../lib/prompter.ts';
import { terminalPrompter } from '../lib/prompter.ts';

const USAGE = `Usage: aka findings prune [--apply] [--skipped-dirs [--keep <dir>]...]

Find code-context findings on a kind of capture their rule does not run on.

With --skipped-dirs, also find medium and low folder-scan findings under
~/Library, ~/AppData and .claude/worktrees, except editors' local history and
chats. A scan of your home folder or a repository skips those directories, but a
scan aimed inside one does not, and a stored finding does not say which scan it
came from. Use --keep for each directory there that you scan on purpose.

Never touches a secret, or a high or critical finding. Changes nothing without
--apply, and a deletion cannot be undone.

  --apply         Delete them. Without it, only report.
  --dry-run       Only report (the default).
  --skipped-dirs  Include the directories above.
  --keep <dir>    Leave this directory out of --skipped-dirs. Can be repeated.
  --home <dir>    Use this AKA home instead of ~/.aka.
`;

// The rules whose stored findings are judged by the kinds the rule runs on.
const SCOPED_RULE_IDS: ReadonlySet<string> = new Set([
  'core-code-context/file-path',
  'core-code-context/localhost-ref',
  'core-code-context/internal-domain',
  'core-code-context/db-table-name',
]);

/** The kinds each of those rules is limited to. A rule with no limit is left out. */
export function staleRuleScopes(rules: readonly Rule[]): RuleKindScope[] {
  return rules.flatMap((rule) => {
    const eventKinds = rule.appliesTo?.eventKinds;
    return SCOPED_RULE_IDS.has(rule.id) && eventKinds !== undefined
      ? [{ ruleId: rule.id, eventKinds }]
      : [];
  });
}

// A path as spelled and as it is on disk: a stored path can be either.
function spellings(path: string): string[] {
  try {
    return [...new Set([path, realpathSync(path), realpathSync.native(path)])];
  } catch {
    return [path];
  }
}

const plural = (n: number, noun: string): string => `${String(n)} ${noun}${n === 1 ? '' : 's'}`;

export function runFindings(
  argv: string[],
  io: Prompter = terminalPrompter(),
  deps: { rules?: readonly Rule[]; home?: string; managed?: ManagedSettings | null } = {},
): void {
  let values: {
    home?: string | undefined;
    apply?: boolean | undefined;
    'dry-run'?: boolean | undefined;
    'skipped-dirs'?: boolean | undefined;
    keep?: string[] | undefined;
  };
  let positionals: string[];
  try {
    ({ values, positionals } = parseArgs({
      args: argv,
      options: {
        ...HOME_OPTION,
        apply: { type: 'boolean' },
        'dry-run': { type: 'boolean' },
        'skipped-dirs': { type: 'boolean' },
        keep: { type: 'string', multiple: true },
      },
      allowPositionals: true,
    }));
  } catch {
    io.err(USAGE);
    process.exitCode = 1;
    return;
  }
  const apply = values.apply === true;
  const skippedDirs = values['skipped-dirs'] === true;
  const keep = values.keep ?? [];
  if (
    positionals.length !== 1 ||
    positionals[0] !== 'prune' ||
    (apply && values['dry-run'] === true) ||
    (keep.length > 0 && !skippedDirs) ||
    keep.some((dir) => dir === '')
  ) {
    io.err(USAGE);
    process.exitCode = 1;
    return;
  }

  const base = homeBase(values.home);
  const { settings } = readEffectiveSettings(base, deps.managed);
  const opts = {
    ruleScopes: staleRuleScopes(deps.rules ?? bundledDetections().flatMap((pack) => pack.rules)),
    ...(skippedDirs
      ? {
          skippedDirs: {
            homes: spellings(deps.home ?? homedir()),
            keep: keep.flatMap((dir) => spellings(resolve(dir))),
          },
        }
      : {}),
    holdUnsent: syncLaneRetentionFor(settings, base).kind !== 'sweep',
  };
  const db = openLocalDatabase(dataDir(base));
  try {
    const report = db.staleFindings.preview(opts);
    const total = report.ruleScoped + report.skippedDirs;
    if (total === 0) {
      io.out('No findings to delete.\n');
    } else if (apply) {
      const out = db.staleFindings.prune(opts);
      io.out(
        `Deleted ${plural(out.findings, 'finding')} and ${plural(out.events, 'empty scan event')}.\n`,
      );
      io.out('Freed pages are reused by new captures; the file itself does not shrink.\n');
    } else {
      io.out(`Would delete ${plural(total, 'finding')}:\n`);
      io.out(`  ${String(report.ruleScoped)} from rules that do not run on that capture\n`);
      if (skippedDirs) {
        io.out(
          `  ${String(report.skippedDirs)} in directories a home or repository scan skips, ` +
            'including any from a scan aimed inside one\n',
        );
      }
      io.out(`and ${plural(report.events, 'scan event')} left empty by it.\n`);
    }
    if (report.keptSevere > 0) {
      io.out(`${String(report.keptSevere)} kept there: secrets, or high or critical.\n`);
    }
    if (report.held > 0) {
      io.out(`${String(report.held)} kept: not yet sent to a deployment.\n`);
    }
    if (total > 0 && isAttached(settings)) {
      io.out(
        'This machine is attached: what it already sent stays with your deployment, and the\n' +
          'lower finding count it reports next may be flagged there as a change to the store.\n',
      );
    }
    if (!apply && total > 0) io.out('Run again with --apply to delete. This cannot be undone.\n');
  } finally {
    db.close();
  }
}
