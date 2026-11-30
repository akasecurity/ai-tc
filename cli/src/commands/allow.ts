import { userInfo } from 'node:os';
import { parseArgs } from 'node:util';

import { maskMatch, scan } from '@akasecurity/detections';
import type { LocalDatabase } from '@akasecurity/persistence';
import { openLocalDatabase } from '@akasecurity/persistence';
import type { FingerprintKey } from '@akasecurity/plugin-sdk';
import {
  dataDir,
  identityFingerprint,
  loadOrCreateFingerprintKey,
  registerBundledPacks,
  resolveRepo,
} from '@akasecurity/plugin-sdk';
import type {
  AllowRule,
  AllowRuleCreatedVia,
  AllowRuleMatcher,
  ExceptionConditions,
  IdentityAttribute,
} from '@akasecurity/schema';
import {
  allowRuleRefusal,
  describeAllowRule,
  DetectionCategory,
  exceptionAppliesWhere,
  freeTextIdentityProblem,
  IDENTITY_ATTRIBUTE_RULES,
  IdentityAttribute as IdentityAttributeSchema,
  normalizeEmailDomain,
} from '@akasecurity/schema';

import { HOME_OPTION, homeBase } from '../lib/args.ts';
import { formatRelative, formatTimestamp } from '../lib/duration.ts';
import type { Prompter } from '../lib/prompter.ts';
import { terminalPrompter } from '../lib/prompter.ts';

const ALLOW_HELP = `Allow your own data through: values you own are not redacted or counted.

Tell AKA who you are:     aka allow me                     your email, phone, name, address
Your email domain:        aka allow domain <domain>        every address at it (not gmail.com etc.)
Test fixtures:            aka allow path <glob> --category pii|secret
Review / undo:            aka allow list · show <id> · revoke <id>

Allow rules are written by a person at a terminal, never by an agent, so
creating one needs an interactive terminal.
One repository only:      --this-repo | --repo <name>   (required for secrets)
Every rule needs --reason "<why>" — it is the audit trail.
`;

const VERB_HELP: Record<string, string> = {
  me: `Usage: aka allow me [--email] [--phone] [--name] [--address] [flags]

Asks for your own email address, phone number, name and postal address, and
writes one identity rule for each one you give. With no attribute flag, asks
for all four; press Enter to skip one. Values are stored only as keyed
fingerprints and a masked preview.

A name or address is matched against the text written after a label such as
"My name is" or "Address:", so type it the way you write it.

Flags:
  --email | --phone | --name | --address   ask only for these
  --this-repo | --repo <name>              apply only in one repository
  --reason "<why>"                         default: "my own <attribute>"
  --home <dir>                             alternate AKA home (default: ~/.aka)
`,
  domain: `Usage: aka allow domain <domain> [flags]

Lets every email address at <domain> and its subdomains through. A public
mailbox provider (gmail.com, outlook.com, …) is refused: add your own address
with 'aka allow me --email' instead.

Flags:
  --this-repo | --repo <name>   apply only in one repository
  --reason "<why>"              required; prompted if omitted
  --yes                         skip the confirmation
  --home <dir>                  alternate AKA home (default: ~/.aka)

Example: aka allow domain example.com --reason "our company domain"
`,
  path: `Usage: aka allow path <glob> --category pii|secret [--rule <ruleId>] [flags]

Lets detections of one category through in files whose path matches <glob>,
such as test fixtures. A glob that does not start with / or ** matches at any
depth; a trailing / covers everything below. A rule for secrets must be
limited to one repository.

Flags:
  --category <c>                pii or secret (required)
  --rule <ruleId>               only this detection rule
  --this-repo | --repo <name>   apply only in one repository
  --reason "<why>"              required; prompted if omitted
  --yes                         skip the confirmation
  --home <dir>                  alternate AKA home (default: ~/.aka)

Example: aka allow path 'test/fixtures/' --category secret --this-repo --reason "fake keys"
`,
  list: `Usage: aka allow list [--all]

Active allow rules; --all includes revoked ones.
`,
  show: `Usage: aka allow show <id>

Full detail for one allow rule (an id prefix is enough), with its recent matches.
`,
  revoke: `Usage: aka allow revoke <id> [--reason "<why>"]

Revoke an allow rule. Revocation is immediate and the row is kept.
`,
};

const REPO_OPTIONS = {
  repo: { type: 'string' },
  'this-repo': { type: 'boolean' },
} as const;

const CREATE_OPTIONS = {
  ...HOME_OPTION,
  ...REPO_OPTIONS,
  reason: { type: 'string' },
  yes: { type: 'boolean' },
  help: { type: 'boolean', short: 'h' },
} as const;

const SHOWN_HITS = 10;

function resolveCreatedBy(): string {
  try {
    return userInfo().username;
  } catch {
    return 'unknown';
  }
}

function shortId(id: string): string {
  return id.slice(0, 6);
}

function requireTerminal(io: Prompter): void {
  if (!io.isInteractive) {
    throw new Error(
      'allow rules are written by a person at a terminal, never by an agent or a script — run this in your own terminal',
    );
  }
}

function conditionsFrom(values: {
  repo?: string;
  'this-repo'?: boolean;
}): ExceptionConditions | null {
  const named = values.repo?.trim();
  if (values['this-repo'] === true && named !== undefined) {
    throw new Error('pick one of --repo <name> or --this-repo');
  }
  if (named !== undefined) {
    if (named === '') throw new Error('--repo needs a repository name');
    return { repo: named };
  }
  if (values['this-repo'] !== true) return null;
  const repo = resolveRepo(process.cwd());
  if (repo === undefined) {
    throw new Error(
      'the working directory is not inside a git repository, so --this-repo has nothing to scope to — name one with --repo <name>',
    );
  }
  return { repo };
}

function optionalReason(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  return trimmed === undefined || trimmed === '' ? undefined : trimmed;
}

async function reasonFrom(value: string | undefined, io: Prompter): Promise<string> {
  const given = value?.trim();
  if (given !== undefined && given !== '') return given;
  const asked = (await io.ask('Reason (recorded in the audit trail): ')).trim();
  if (asked === '') throw new Error('a reason is required');
  return asked;
}

async function confirm(io: Prompter, what: string, yes: boolean): Promise<void> {
  if (yes) return;
  const answer = (await io.ask(`Allow ${what}? [y/N] `)).trim().toLowerCase();
  if (answer !== 'y' && answer !== 'yes') throw new Error('cancelled — nothing was written');
}

function refuseOrThrow(matcher: AllowRuleMatcher, conditions: ExceptionConditions | null): void {
  const refusal = allowRuleRefusal(matcher, conditions);
  if (refusal !== null) throw new Error(refusal);
}

function printCreated(io: Prompter, rule: AllowRule): void {
  io.out(
    `Allowed ${describeAllowRule(rule)} (${exceptionAppliesWhere(rule.conditions)}). Id ${shortId(rule.id)} — undo with 'aka allow revoke ${shortId(rule.id)}'.\n`,
  );
}

const ATTRIBUTE_QUESTIONS: Record<IdentityAttribute, string> = {
  email: 'Your email address',
  phone: 'Your phone number',
  name: 'Your name',
  address: 'Your postal address (one line)',
};

// Email and phone must be values the rules detect, or the rule would never
// apply; a name or address is free text read after its label.
function checkIdentityValue(attribute: IdentityAttribute, value: string): void {
  if (attribute === 'name' || attribute === 'address') {
    const problem = freeTextIdentityProblem(attribute, value);
    if (problem !== null) throw new Error(problem);
    return;
  }
  const rules = IDENTITY_ATTRIBUTE_RULES[attribute];
  // The phone rules fire only beside a label, so the value is checked as it
  // would be written.
  const detected = scan(`${attribute}: ${value}`).some((m) => rules.includes(m.ruleId));
  if (!detected) {
    throw new Error(
      `that does not look like ${attribute === 'email' ? 'an email address' : 'a phone number'}`,
    );
  }
}

function identityMatcher(
  attribute: IdentityAttribute,
  value: string,
  key: FingerprintKey,
): AllowRuleMatcher {
  return {
    kind: 'identity',
    attribute,
    fingerprints: IDENTITY_ATTRIBUTE_RULES[attribute].map((ruleId) => ({
      ruleId,
      valueFingerprint: identityFingerprint(key, ruleId, value),
    })),
    keyVersion: key.version,
  };
}

/**
 * Ask for each of `attributes` in turn and write an identity rule for each one
 * answered. Shared by `aka allow me` and the `aka init` step. Returns the rules
 * written.
 */
export async function promptIdentityRules(
  db: LocalDatabase,
  dir: string,
  io: Prompter,
  opts: {
    attributes: readonly IdentityAttribute[];
    conditions: ExceptionConditions | null;
    reason?: string | undefined;
    createdVia: AllowRuleCreatedVia;
  },
): Promise<AllowRule[]> {
  requireTerminal(io);
  registerBundledPacks();
  const written: AllowRule[] = [];
  let key: FingerprintKey | undefined;
  for (const attribute of opts.attributes) {
    const value = (await io.ask(`${ATTRIBUTE_QUESTIONS[attribute]} (Enter to skip): `)).trim();
    if (value === '') continue;
    try {
      checkIdentityValue(attribute, value);
    } catch (err) {
      io.err(`Skipped: ${(err as Error).message}\n`);
      continue;
    }
    key ??= loadOrCreateFingerprintKey(dir);
    const matcher = identityMatcher(attribute, value, key);
    try {
      const rule = await db.allowRules.create({
        matcher,
        label: maskMatch(value),
        justification: opts.reason ?? `my own ${attribute}`,
        conditions: opts.conditions,
        createdBy: resolveCreatedBy(),
        createdVia: opts.createdVia,
      });
      written.push(rule);
      printCreated(io, rule);
    } catch (err) {
      io.err(`Skipped: ${(err as Error).message}\n`);
    }
  }
  return written;
}

async function runMe(argv: string[], io: Prompter): Promise<void> {
  const { values } = parseArgs({
    args: argv,
    options: {
      ...CREATE_OPTIONS,
      email: { type: 'boolean' },
      phone: { type: 'boolean' },
      name: { type: 'boolean' },
      address: { type: 'boolean' },
    },
  });
  if (values.help) {
    io.out(VERB_HELP.me ?? '');
    return;
  }
  requireTerminal(io);
  const picked = IdentityAttributeSchema.options.filter((attribute) => values[attribute] === true);
  const attributes = picked.length > 0 ? picked : IdentityAttributeSchema.options;
  const conditions = conditionsFrom(values);
  const dir = dataDir(homeBase(values.home));
  const db = openLocalDatabase(dir);
  try {
    const written = await promptIdentityRules(db, dir, io, {
      attributes,
      conditions,
      reason: optionalReason(values.reason),
      createdVia: 'cli',
    });
    if (written.length === 0) io.out('No allow rules written.\n');
  } finally {
    db.close();
  }
}

async function writeRule(
  io: Prompter,
  home: string | undefined,
  matcher: AllowRuleMatcher,
  label: string,
  conditions: ExceptionConditions | null,
  reason: string,
  yes: boolean,
): Promise<void> {
  const what = `${describeAllowRule({ matcher, label })} (${exceptionAppliesWhere(conditions)})`;
  await confirm(io, what, yes);
  const db = openLocalDatabase(dataDir(homeBase(home)));
  try {
    const rule = await db.allowRules.create({
      matcher,
      label,
      justification: reason,
      conditions,
      createdBy: resolveCreatedBy(),
      createdVia: 'cli',
    });
    printCreated(io, rule);
  } finally {
    db.close();
  }
}

async function runDomain(argv: string[], io: Prompter): Promise<void> {
  const { values, positionals } = parseArgs({
    args: argv,
    options: CREATE_OPTIONS,
    allowPositionals: true,
  });
  if (values.help) {
    io.out(VERB_HELP.domain ?? '');
    return;
  }
  requireTerminal(io);
  const given = positionals[0];
  if (given === undefined || positionals.length > 1) throw new Error('name one domain');
  const domain = normalizeEmailDomain(given);
  const matcher: AllowRuleMatcher = { kind: 'email-domain', domain };
  const conditions = conditionsFrom(values);
  refuseOrThrow(matcher, conditions);
  const reason = await reasonFrom(values.reason, io);
  await writeRule(io, values.home, matcher, domain, conditions, reason, values.yes === true);
}

async function runPath(argv: string[], io: Prompter): Promise<void> {
  const { values, positionals } = parseArgs({
    args: argv,
    options: { ...CREATE_OPTIONS, category: { type: 'string' }, rule: { type: 'string' } },
    allowPositionals: true,
  });
  if (values.help) {
    io.out(VERB_HELP.path ?? '');
    return;
  }
  requireTerminal(io);
  const glob = positionals[0]?.trim();
  if (glob === undefined || glob === '' || positionals.length > 1) throw new Error('name one glob');
  const category = DetectionCategory.safeParse(values.category);
  if (!category.success || (category.data !== 'pii' && category.data !== 'secret')) {
    throw new Error('--category must be pii or secret');
  }
  const ruleId = values.rule?.trim();
  const matcher: AllowRuleMatcher = {
    kind: 'path',
    glob,
    category: category.data,
    ...(ruleId ? { ruleId } : {}),
  };
  const conditions = conditionsFrom(values);
  refuseOrThrow(matcher, conditions);
  const reason = await reasonFrom(values.reason, io);
  await writeRule(io, values.home, matcher, glob, conditions, reason, values.yes === true);
}

async function findRule(db: LocalDatabase, prefix: string): Promise<AllowRule> {
  const rule = await db.allowRules.getByIdPrefix(prefix);
  if (!rule) throw new Error(`no allow rule matches '${prefix}' — see 'aka allow list --all'`);
  return rule;
}

async function runList(argv: string[], io: Prompter): Promise<void> {
  const { values } = parseArgs({
    args: argv,
    options: { ...HOME_OPTION, all: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } },
  });
  if (values.help) {
    io.out(VERB_HELP.list ?? '');
    return;
  }
  const db = openLocalDatabase(dataDir(homeBase(values.home)));
  try {
    const rules = await db.allowRules.list({ includeRevoked: values.all === true });
    if (rules.length === 0) {
      io.out(`No ${values.all ? '' : 'active '}allow rules. Start with 'aka allow me'.\n`);
      return;
    }
    for (const rule of rules) {
      const state = rule.revokedAt === null ? '' : ' [revoked]';
      io.out(
        `${shortId(rule.id)}  ${describeAllowRule(rule)} — ${exceptionAppliesWhere(rule.conditions)}, used ${String(rule.useCount)}×${state}\n`,
      );
    }
  } finally {
    db.close();
  }
}

async function runShow(argv: string[], io: Prompter): Promise<void> {
  const { values, positionals } = parseArgs({
    args: argv,
    options: { ...HOME_OPTION, help: { type: 'boolean', short: 'h' } },
    allowPositionals: true,
  });
  if (values.help) {
    io.out(VERB_HELP.show ?? '');
    return;
  }
  const prefix = positionals[0];
  if (prefix === undefined) throw new Error('name an allow rule id');
  const db = openLocalDatabase(dataDir(homeBase(values.home)));
  try {
    const rule = await findRule(db, prefix);
    const lines = [
      `Id:          ${rule.id}`,
      `Allows:      ${describeAllowRule(rule)}`,
      `Applies:     ${exceptionAppliesWhere(rule.conditions)}`,
      `Reason:      ${rule.justification}`,
      `Uses:        ${String(rule.useCount)}${rule.lastUsedAt ? ` · last ${formatRelative(rule.lastUsedAt)}` : ''}`,
      `Created:     ${formatTimestamp(rule.createdAt)} by ${rule.createdBy}`,
    ];
    if (rule.revokedAt !== null) {
      lines.push(
        `Revoked:     ${formatTimestamp(rule.revokedAt)} by ${rule.revokedBy ?? 'unknown'}${rule.revokeReason ? ` — ${rule.revokeReason}` : ''}`,
      );
    }
    io.out(`${lines.join('\n')}\n`);
    const hits = db.exceptedHits.listForException(rule.id, SHOWN_HITS);
    if (hits.length > 0) {
      io.out('\nRecent matches (not counted as findings):\n');
      for (const hit of hits) {
        const where = hit.line === undefined ? '' : `  line ${String(hit.line)}`;
        io.out(`  ${formatTimestamp(hit.detectedAt)}  ${hit.maskedMatch}${where}\n`);
      }
    }
  } finally {
    db.close();
  }
}

async function runRevoke(argv: string[], io: Prompter): Promise<void> {
  const { values, positionals } = parseArgs({
    args: argv,
    options: { ...HOME_OPTION, reason: { type: 'string' }, help: { type: 'boolean', short: 'h' } },
    allowPositionals: true,
  });
  if (values.help) {
    io.out(VERB_HELP.revoke ?? '');
    return;
  }
  const prefix = positionals[0];
  if (prefix === undefined) throw new Error('name an allow rule id');
  const db = openLocalDatabase(dataDir(homeBase(values.home)));
  try {
    const rule = await findRule(db, prefix);
    const revoked = await db.allowRules.revoke(rule.id, resolveCreatedBy(), values.reason);
    io.out(
      revoked
        ? `Revoked ${shortId(rule.id)}: ${describeAllowRule(rule)} is enforced again.\n`
        : `${shortId(rule.id)} was already revoked.\n`,
    );
  } finally {
    db.close();
  }
}

const VERBS: Record<string, (argv: string[], io: Prompter) => Promise<void>> = {
  me: runMe,
  domain: runDomain,
  path: runPath,
  list: runList,
  show: runShow,
  revoke: runRevoke,
};

export const ALLOW_VERBS = Object.keys(VERBS);

export async function runAllow(argv: string[], io: Prompter = terminalPrompter()): Promise<void> {
  const [verb, ...rest] = argv;
  const handler = verb === undefined ? undefined : VERBS[verb];
  if (!handler) {
    io.out(ALLOW_HELP);
    return;
  }
  await handler(rest, io);
}
