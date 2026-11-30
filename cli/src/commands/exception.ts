import { existsSync } from 'node:fs';
import { userInfo } from 'node:os';
import { parseArgs } from 'node:util';

import { getLoadedRules, maskMatch, scan } from '@akasecurity/detections';
import type { BlockedDetection, LocalDatabase } from '@akasecurity/persistence';
import type { CreateExceptionInput } from '@akasecurity/persistence';
import {
  BLOCKED_DETECTIONS_RETENTION_MS,
  createKeyProvider,
  keysDir,
  keyStateOf,
  openLocalDatabase,
  readWorkspaceSettings,
  SecretVault,
  typedRepoKey,
} from '@akasecurity/persistence';
import type { FingerprintKey } from '@akasecurity/plugin-sdk';
import {
  dataDir,
  fingerprintValue,
  isCurrentKeyVersion,
  loadOrCreateFingerprintKey,
  readFingerprintKey,
  registerBundledPacks,
  resolveRepoAttribution,
  rotateFingerprintKey,
} from '@akasecurity/plugin-sdk';
import type {
  DetectionException,
  ExceptionConditions,
  FingerprintKeyState,
  ResolvedScope,
} from '@akasecurity/schema';
import {
  DetectionCategory,
  DismissMethod,
  exceptionAppliesWhere,
  isKeywordRule,
  isMatchableUnder,
  isRepoShapedScopeKey,
  isVaultConsentValid,
  KEYWORD_GRANT_NOTE,
  PointerToken,
  resolveScopeFlags,
  rotationBlockedLedgerNote,
  scopeFromAnswer,
  VAULT_REFRESH_FAILED_NOTE,
  vaultRefreshShortfallNote,
} from '@akasecurity/schema';

import { HOME_OPTION, homeBase } from '../lib/args.ts';
import { formatRelative, formatTimestamp } from '../lib/duration.ts';
import type { Prompter } from '../lib/prompter.ts';
import { terminalPrompter } from '../lib/prompter.ts';

// Task-oriented top screen (also shown for unknown subcommands): the two
// situations users are actually in first, then the review/undo verbs, then the
// two rules every grant follows.
const EXCEPTION_HELP = `Manage detection exceptions (explicit, audited bypasses).

Just got blocked?         aka exception approve            pick the block, choose scope
Pre-authorize a value:    aka exception add --rule <id>    value via hidden prompt/stdin
Review / undo:            aka exception list · show <id> · revoke <id>
Key hygiene:              aka exception rotate-key         invalidates every grant

Scopes (required, pick one):  --once | --for 30m|1h|24h | --permanent
One repository only:          --this-repo | --repo <repository>
Every exception needs --reason "<why>" — it is the audit trail.
Run 'aka exception <verb> --help' for flags.
`;

const SCOPE_REQUIRED = `a scope is required — pick exactly one (there is no default):
  --once            single use, 30-minute backstop expiry
  --for <duration>  time-limited: 30m, 1h, 24h (max 24h)
  --permanent       until revoked (typed confirmation required)`;

const VERB_HELP: Record<string, string> = {
  approve: `Usage: aka exception approve [reference|value|pointer] [flags]

Grant an exception from a detection blocked in the last 30 minutes. Select the
block by the reference from the block message, the masked value shown there,
or by pasting the blocked value itself. A pasted value is matched by its keyed
fingerprint and never stored or echoed — but it does land in your shell
history, so prefer the reference where that matters.

A vault pointer ([[aka:...]] — quote it in the shell) selects the vaulted
value behind it and requires --reveal: the grant lets the model receive that
value's RAW form at tool boundaries while it is active, with every crossing
audited. Revoke any time with 'aka exception revoke <id>'.

Flags:
  --reveal-to-model   grant reveal-to-model instead of suppression (required with a
                      pointer selector; --reveal is accepted as shorthand)
  --once | --for <30m|1h|24h> | --permanent   scope (required, pick one)
  --this-repo         apply only in the repository the block was recorded in
  --repo <repository> apply only in that repository: a clone URL or host/owner/name
                      (not with --reveal-to-model)
  --reason "<why>"    required; prompted on a terminal if omitted
  --method <m>        the reason as a label: acknowledged, false-positive or
                      test-or-example (optional)
  --yes               skip confirmations (non-interactive use)
  --home <dir>        alternate AKA home (default: ~/.aka)

Example: aka exception approve 3f2a --for 1h --reason "temp deploy creds"
Example: aka exception approve '[[aka:secret:...]]' --reveal-to-model --for 1h --reason "agent needs the live key"
`,
  add: `Usage: aka exception add --rule <ruleId> [--stdin] [flags]

Pre-authorize a value that was not just blocked. The value is NEVER accepted as
an argument — pipe it with --stdin or type it at the hidden prompt. It must
actually match the given rule, or the grant would never apply.

Flags:
  --rule <ruleId>     the detection rule to except (required)
  --stdin             read the value from stdin (otherwise: hidden prompt)
  --once | --for <30m|1h|24h> | --permanent   scope (required, pick one)
  --this-repo         apply only in the repository of the working directory
  --repo <repository> apply only in that repository: a clone URL or host/owner/name
  --reason "<why>"    required; prompted on a terminal if omitted
  --method <m>        the reason as a label: acknowledged, false-positive or
                      test-or-example (optional)
  --yes               skip confirmations (non-interactive use)
  --home <dir>        alternate AKA home (default: ~/.aka)

Example: aka exception add --rule secrets/aws-access-key --stdin --once --reason "rotating today" < key.txt
Example: aka exception add --rule core-pii/email --this-repo --permanent --reason "my own address in my resume"
`,
  list: `Usage: aka exception list [--all]

Active exceptions by default; --all includes expired, consumed, and revoked
grants (kept as audit evidence) with a STATE column.

Example: aka exception list --all
`,
  show: `Usage: aka exception show <id>

Full detail for one exception (id prefix is enough when unambiguous).

Example: aka exception show 3f2a91
`,
  revoke: `Usage: aka exception revoke <id> [--reason "<why>"] [--yes]

Revoke an active exception (id prefix ok). Nothing is deleted — the row is
kept as audit evidence.

Example: aka exception revoke 3f2a91 --reason "no longer needed"
`,
  'rotate-key': `Usage: aka exception rotate-key [--yes]

Mint a new fingerprint key. Rotation is invalidation: EVERY existing grant
stops matching (fingerprints cannot be re-keyed — raw values are never
stored). Active permanent grants are listed so they can be re-approved
deliberately.

Example: aka exception rotate-key
`,
};

// Scope + confirmation flags shared by approve/add.
const SCOPE_OPTIONS = {
  once: { type: 'boolean' },
  for: { type: 'string' },
  permanent: { type: 'boolean' },
  reason: { type: 'string' },
  method: { type: 'string' },
  yes: { type: 'boolean' },
  help: { type: 'boolean', short: 'h' },
} as const;

// registerBundledPacks parses+validates every bundled rule JSON — do it once
// per process (mirrors the runtime's own guard).
let packsRegistered = false;
function ensurePacks(): void {
  if (!packsRegistered) {
    registerBundledPacks();
    packsRegistered = true;
  }
}

// Who grants/revokes. The store records no user identity of its own — every row
// in it belongs to this machine — so the OS account name is the honest source.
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

// Derived exception state (never stored — see the persistence repository).
function stateOf(ex: DetectionException, now = Date.now()): string {
  if (ex.revokedAt !== null) return 'revoked';
  if (ex.maxUses !== null && ex.useCount >= ex.maxUses) return 'consumed';
  if (ex.expiresAt !== null && Date.parse(ex.expiresAt) <= now) return 'expired';
  return 'active';
}

function viaLabel(via: DetectionException['createdVia']): string {
  switch (via) {
    case 'cli-approve':
      return 'approve';
    case 'cli-add':
      return 'add';
    case 'web-approve':
      return 'web approve';
    case 'web-add':
      return 'web add';
    case 'api':
      return 'api';
    case 'setup-triage':
      return 'setup triage';
  }
}

function scopeSummary(ex: Pick<DetectionException, 'scope' | 'expiresAt'>): string {
  if (ex.scope === 'permanent') return 'permanent — until revoked';
  if (ex.expiresAt === null) return ex.scope;
  return `${ex.scope} — expires ${formatTimestamp(ex.expiresAt)} (${formatRelative(ex.expiresAt)})`;
}

// Two-space-indented monochrome table (matches the plain `aka stats` aesthetic).
function renderTable(headers: string[], rows: string[][]): string {
  const widths = headers.map((h, i) =>
    Math.max(h.length, ...rows.map((row) => (row[i] ?? '').length)),
  );
  const line = (cells: string[]): string =>
    `  ${cells
      .map((cell, i) => cell.padEnd(widths[i] ?? 0))
      .join('  ')
      .trimEnd()}\n`;
  return line(headers) + rows.map(line).join('');
}

// ---------------------------------------------------------------------------
// Shared prompt flows
// ---------------------------------------------------------------------------

interface ScopeReasonFlags {
  once?: boolean | undefined;
  for?: string | undefined;
  permanent?: boolean | undefined;
  reason?: string | undefined;
  method?: string | undefined;
}

// Scope and reason, from flags or (on a terminal) interactive prompts. Scope
// is an explicit choice — no flag and no TTY is an error, never a default.
// The label is optional and never prompted for. A bad one is refused before
// the scope and reason prompts, so a reason is never typed for a grant that
// will not be written — though a value or ledger row may already have been
// asked for by then.
async function resolveScopeAndReason(
  flags: ScopeReasonFlags,
  io: Prompter,
): Promise<{ scope: ResolvedScope; reason: string; method: DismissMethod | null }> {
  let method: DismissMethod | null = null;
  if (flags.method !== undefined) {
    const parsed = DismissMethod.safeParse(flags.method);
    if (!parsed.success) {
      throw new Error(`--method must be one of ${DismissMethod.options.join(', ')}`);
    }
    method = parsed.data;
  }
  let scope = resolveScopeFlags({
    once: flags.once,
    for: flags.for,
    permanent: flags.permanent,
  });
  if (scope === null) {
    if (!io.isInteractive) throw new Error(SCOPE_REQUIRED);
    scope = scopeFromAnswer(await io.ask('Scope — once, a duration (30m/1h/24h), or permanent: '));
  }
  let reason = flags.reason?.trim() ?? '';
  if (reason === '') {
    if (!io.isInteractive) {
      throw new Error('--reason "<why>" is required — it is the audit trail');
    }
    reason = (await io.ask('Reason (recorded in the audit trail): ')).trim();
    if (reason === '') throw new Error('a non-empty reason is required — it is the audit trail');
  }
  return { scope, reason, method };
}

// The --permanent guard: on a terminal the user types the masked value back
// (a deliberate, value-specific confirmation); non-interactively --yes is
// required and a loud warning is printed.
async function confirmPermanent(io: Prompter, maskedValue: string, yes: boolean): Promise<void> {
  if (io.isInteractive) {
    io.out('A permanent exception never expires — it applies until explicitly revoked.\n');
    const typed = await io.ask(`Type the masked value ${maskedValue} to confirm: `);
    if (typed.trim() !== maskedValue) {
      throw new Error('confirmation did not match — nothing was created');
    }
    return;
  }
  if (!yes) {
    throw new Error(
      'a permanent exception requires confirmation — run on a terminal, or pass --yes to proceed non-interactively',
    );
  }
  io.err(
    'WARNING: creating a PERMANENT exception without interactive confirmation (--yes). It applies until explicitly revoked — review with: aka exception list\n',
  );
}

async function createGrant(
  db: LocalDatabase,
  input: CreateExceptionInput,
): Promise<DetectionException> {
  try {
    return await db.exceptions.create(input);
  } catch (err) {
    if ((err as { code?: string }).code === 'duplicate-active-exception') {
      throw new Error(
        `an active exception already exists for rule "${input.ruleId}" and this value — see 'aka exception list' and revoke it before granting a new one`,
        { cause: err },
      );
    }
    throw err;
  }
}

function printGranted(io: Prompter, ex: DetectionException): void {
  io.out(
    `Exception granted: ${shortId(ex.id)}  ${ex.ruleId}  ${ex.maskedValue}  ${scopeSummary(ex)}  · applies ${exceptionAppliesWhere(ex.conditions)}\n`,
  );
}

interface RepoFlags {
  repo?: string | undefined;
  'this-repo'?: boolean | undefined;
}

const REPO_ARGUMENT =
  '--repo needs one repository: a clone URL, or host/owner/name such as github.com/acme/payments';

const REPO_OPTIONS = {
  repo: { type: 'string' },
  'this-repo': { type: 'boolean' },
} as const;

// `--this-repo` resolves through `thisRepo`, which differs per verb: approve
// uses the repository the block was recorded in, add uses the working
// directory's. The key is the one the hooks stamp on a capture, so the grant's
// condition compares equal at enforcement and no other checkout matches it.
function repoConditions(
  flags: RepoFlags,
  thisRepo: () => string | null,
  noRepoMessage: string,
): ExceptionConditions | null {
  const named = flags.repo?.trim();
  if (flags['this-repo'] === true && named !== undefined) {
    throw new Error('pick one of --repo <repository> or --this-repo');
  }
  if (named !== undefined) {
    const key = existsSync(named) ? undefined : typedRepoKey(named);
    if (key === undefined) throw new Error(REPO_ARGUMENT);
    return { repo: key };
  }
  if (flags['this-repo'] !== true) return null;
  const repo = thisRepo();
  // A ledger row an older build wrote holds a bare name, which names no one repository.
  if (repo === null || !isRepoShapedScopeKey(repo)) throw new Error(noRepoMessage);
  return { repo };
}

// The reveal path matches grants without conditions only, so a repo-scoped
// reveal grant would never reveal anything.
function refuseRepoOnReveal(flags: RepoFlags): void {
  if (flags.repo !== undefined || flags['this-repo'] === true) {
    throw new Error(
      'a reveal-to-model grant cannot be scoped to a repository — drop --repo/--this-repo',
    );
  }
}

function noteKeywordRule(io: Prompter, ruleId: string): void {
  ensurePacks();
  const rule = getLoadedRules().find((r) => r.id === ruleId);
  if (rule !== undefined && isKeywordRule(rule)) io.out(`Note: ${KEYWORD_GRANT_NOTE}\n`);
}

// ---------------------------------------------------------------------------
// approve — grant from the blocked-detections ledger (the primary flow)
// ---------------------------------------------------------------------------

// One ledger row as the picker lists it. A row the approve step will refuse is
// marked here rather than left to look selectable — the web strip disables those
// rows, and a picker that offers one and then refuses it wastes the choice.
function blockedLine(entry: BlockedDetection, key: FingerprintKey | null): string {
  const line = `${entry.reference}  ${entry.maskedValue}  ${entry.ruleId}  ${formatRelative(entry.blockedAt)}`;
  return isCurrentKeyVersion(key, entry.keyVersion)
    ? line
    : `${line}  [not approvable: recorded under key v${String(entry.keyVersion)}]`;
}

// A key resolution can fail three ways, and only one of them may be answered
// with "delete it": deleting a healthy key over a permissions error destroys
// every grant on the machine, because the replacement carries fresh material
// that no stored fingerprint was written under. The floor read is a store
// problem wearing a key-shaped error, so it is separated out first.
function keyAccessHint(err: unknown, dir: string): string {
  const code: unknown = (err as { code?: unknown } | null)?.code;
  if (code === 'floor-unreadable') {
    return `The local store could not be read, and a key minted without it could reuse a version already in use — fix the store first (${dir}/aka.db).`;
  }
  return typeof code === 'string'
    ? `Check the permissions on ${dir}/exception.key — do not delete it, that invalidates every existing grant.`
    : `Delete ${dir}/exception.key to start fresh — grants written under it already cannot match.`;
}

// The key as the approve flow needs it: read-only, never minting. Minting here
// would change which key is current as a side effect of a LOOKUP, orphaning
// every existing grant to answer a search — and on a store whose key was
// deleted it would hand fresh material a version stored rows already claim.
function readKeyForApprove(dir: string): FingerprintKey | null {
  try {
    return readFingerprintKey(dir);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`cannot read the fingerprint key: ${message}\n${keyAccessHint(err, dir)}`, {
      cause: err,
    });
  }
}

// A ledger row reduced to the fields a grant is built from — the one place this
// file derives them FROM A LEDGER ROW, so the version check below sits on that
// path rather than beside it, and a selection path added later has somewhere
// obvious to go.
//
// The row carries the fingerprint computed when the hook blocked, under
// whichever key was live then; the ledger is retained far longer than a rotation
// takes, so a row can outlive its key. Enforcement fingerprints under the
// CURRENT key and scopes its bundle query to that version, so a grant built from
// such a row is inert the moment it is created — and reporting success for one
// is worse than the grant going quiet, because the operator just deliberately
// created this one.
//
// A reveal grant from a vault pointer deliberately does NOT come through here.
// Its identity — rule, fingerprint, key version — is read off one vault row (the
// row's IDENTITY fingerprint, the same space the ledger and runtime use, so the
// grant covers a padded and a clean occurrence alike) and matched on that same triple at every crossing, so a row a fingerprint re-key
// skipped keeps its old fingerprint and old version together and its grant still
// resolves. Refusing it on the current version would refuse a grant that does
// enforce. Only the ledger path is scoped to the current version.
function grantFieldsFrom(
  entry: BlockedDetection,
  key: FingerprintKey | null,
): Pick<
  CreateExceptionInput,
  'ruleId' | 'category' | 'valueFingerprint' | 'keyVersion' | 'maskedValue'
> {
  if (!isCurrentKeyVersion(key, entry.keyVersion)) {
    throw new Error(
      key === null
        ? `cannot approve ${entry.reference}: the fingerprint key file is missing, so the fingerprint recorded for it can no longer be matched — trigger the detection again`
        : `cannot approve ${entry.reference}: it was blocked under fingerprint key v${String(entry.keyVersion)} and the key is now v${String(key.version)}, so a grant from it could never match — trigger the detection again`,
    );
  }
  return {
    ruleId: entry.ruleId,
    category: entry.category,
    valueFingerprint: entry.valueFingerprint,
    keyVersion: entry.keyVersion,
    maskedValue: entry.maskedValue,
  };
}

async function pickBlocked(
  entries: BlockedDetection[],
  selector: string | undefined,
  io: Prompter,
  key: FingerprintKey | null,
): Promise<BlockedDetection> {
  if (selector !== undefined) {
    // The selector is the ledger reference (as printed in the block message),
    // the masked value the user saw there, or the blocked value itself pasted
    // back. A pasted value is reduced to its keyed fingerprint for the
    // comparison — it is never stored, and because it may be a live secret it
    // is never echoed back in any message below.
    const matches = entries.filter(
      (e) => e.reference.startsWith(selector) || e.maskedValue === selector,
    );
    const exact = matches.find((e) => e.reference === selector);
    if (exact) return exact;
    if (matches.length === 1 && matches[0]) return matches[0];
    if (matches.length > 1) {
      throw new Error(
        `the selector matches ${String(matches.length)} recent blocks — run 'aka exception approve' bare to pick from the list`,
      );
    }
    if (key === null) {
      throw new Error(
        `no blocked detection matches that reference, and matching by value needs the fingerprint key — none exists on this machine`,
      );
    }
    const fingerprint = fingerprintValue(key, selector);
    const byValue = entries.filter(
      (e) => isCurrentKeyVersion(key, e.keyVersion) && e.valueFingerprint === fingerprint,
    );
    const newest = byValue[0];
    if (newest) {
      const rules = new Set(byValue.map((e) => e.ruleId));
      if (rules.size > 1) {
        throw new Error(
          `that value was blocked under ${String(rules.size)} different rules — run 'aka exception approve' bare to pick which rule to except`,
        );
      }
      // Same value, same rule, blocked more than once: the rows are
      // interchangeable grant material (entries arrive newest-first).
      return newest;
    }
    throw new Error(
      `no blocked detection matches that reference or value — run 'aka exception approve' to list recent blocks`,
    );
  }
  const only = entries[0];
  if (entries.length === 1 && only) {
    io.out(`Approving the only recent block:\n  ${blockedLine(only, key)}\n`);
    return only;
  }
  if (!io.isInteractive) {
    io.err(`Blocked in the last 30 minutes:\n`);
    for (const entry of entries) io.err(`  ${blockedLine(entry, key)}\n`);
    throw new Error('pass the reference to approve: aka exception approve <reference>');
  }
  io.out('Blocked in the last 30 minutes:\n');
  entries.forEach((entry, i) => {
    io.out(`  ${String(i + 1)}) ${blockedLine(entry, key)}\n`);
  });
  const answer = await io.ask(`Which one? [1-${String(entries.length)}]: `);
  const index = Number.parseInt(answer.trim(), 10);
  const picked = Number.isInteger(index) ? entries[index - 1] : undefined;
  // Never echo the answer: the prompt sits under a list of the user's own
  // blocked secrets, and a pasted VALUE instead of a number must not land in
  // stderr or captured logs.
  if (!picked)
    throw new Error(`invalid choice — enter a number between 1 and ${String(entries.length)}`);
  return picked;
}

// The category segment of a pointer token. Safe on any parsed PointerToken:
// the token grammar pins the segment to the DetectionCategory members.
function pointerCategory(pointer: string): DetectionCategory {
  const body = pointer.slice('[[aka:'.length);
  return DetectionCategory.parse(body.slice(0, body.indexOf(':')));
}

// Mint a reveal-to-model grant for the vaulted value behind a pointer. The
// grant identity (rule, fingerprint, key version) comes from the vault row —
// the raw value never enters this process, and only masked/descriptor data is
// ever printed.
async function runApproveReveal(
  pointer: string,
  values: ScopeReasonFlags & { yes?: boolean | undefined },
  io: Prompter,
  base: string,
): Promise<void> {
  const dir = dataDir(base);
  const db = openLocalDatabase(dir);
  try {
    const vault = new SecretVault({
      repo: db.secretVault,
      keys: createKeyProvider(readWorkspaceSettings(base).vaultKeyCustody, keysDir(base)),
      // Read live so a consent revocation applies to the very next call.
      isConsented: () => isVaultConsentValid(readWorkspaceSettings(base).vaultConsent),
    });
    const identity = await vault.resolvePointerIdentity(pointer);
    if (identity === null) {
      throw new Error(
        'the pointer is unknown here — not one this machine issued (forged or tampered), its vault entry was purged, or the key material is unavailable; nothing was granted',
      );
    }
    // Badge data only. A vanished descriptor still never shows raw anything.
    const descriptor = await vault.describePointer(pointer);
    const maskedValue = descriptor?.maskedMatch ?? '···';
    const { scope, reason, method } = await resolveScopeAndReason(values, io);
    if (scope.scope === 'permanent') {
      await confirmPermanent(io, maskedValue, values.yes === true);
    }
    const granted = await createGrant(db, {
      ruleId: identity.ruleId,
      category: descriptor?.category ?? pointerCategory(pointer),
      valueFingerprint: identity.valueFingerprint,
      keyVersion: identity.fingerprintKeyVersion,
      maskedValue,
      capability: 'reveal_to_model',
      ...scope,
      justification: reason,
      method,
      conditions: null,
      createdBy: resolveCreatedBy(),
      createdVia: 'cli-approve',
    });
    io.out(
      `Reveal grant ${shortId(granted.id)}: ${granted.ruleId}  ${granted.maskedValue}  ${scopeSummary(granted)}\n` +
        `While this grant is active the model can receive this value's RAW form at\n` +
        `tool boundaries. Every crossing is audited. Revoke with: aka exception revoke ${shortId(granted.id)}\n`,
    );
  } finally {
    db.close();
  }
}

async function runApprove(argv: string[], io: Prompter): Promise<void> {
  const { values, positionals } = parseArgs({
    args: argv,
    options: {
      ...HOME_OPTION,
      ...SCOPE_OPTIONS,
      ...REPO_OPTIONS,
      'reveal-to-model': { type: 'boolean' },
      // Shorthand for --reveal-to-model.
      reveal: { type: 'boolean' },
    },
    allowPositionals: true,
  });
  if (values.help) {
    io.out(VERB_HELP.approve ?? '');
    return;
  }
  const base = homeBase(values.home);
  const wantsReveal = values['reveal-to-model'] === true || values.reveal === true;
  if (wantsReveal) refuseRepoOnReveal(values);
  // A pointer selector routes to the vault, not the blocked-detections ledger.
  const candidate = positionals[0]?.trim();
  const pointer = candidate === undefined ? undefined : PointerToken.safeParse(candidate);
  if (pointer?.success === true) {
    if (!wantsReveal) {
      throw new Error(
        'that selector is a vault pointer — approving one mints a reveal-to-model grant, which must be asked for explicitly: add --reveal-to-model',
      );
    }
    await runApproveReveal(pointer.data, values, io, base);
    return;
  }
  const dir = dataDir(base);
  const db = openLocalDatabase(dir);
  try {
    const entries = await db.exceptions.recentBlocked();
    if (entries.length === 0) {
      io.out(
        `Nothing was blocked in the last 30 minutes, so there is nothing to approve.\nTo pre-authorize a value instead: aka exception add --rule <ruleId>\n`,
      );
      return;
    }
    // `candidate` already trimmed paste artifacts (a multi-line paste arrives
    // with embedded newlines); a whitespace-only selector falls back to the
    // bare picker.
    // Resolved ONCE: the picker fingerprints a by-value selector with it and
    // marks rows it will refuse, and the guard below checks the chosen row
    // against it. Reading the file twice duplicated the parse and left a window
    // for the two reads to disagree.
    const key = readKeyForApprove(dir);
    const entry = await pickBlocked(entries, candidate === '' ? undefined : candidate, io, key);

    // Derived — and so refused — BEFORE prompting for scope and reason: a row
    // this rejects stays unusable whatever the user answers, and asking for a
    // reason first spends the answer on a grant that is never written.
    const grant = grantFieldsFrom(entry, key);
    const conditions = repoConditions(
      values,
      () => entry.repo,
      `no repository is recorded for ${entry.reference}, so --this-repo has nothing to scope to — name one with --repo <repository>`,
    );
    noteKeywordRule(io, entry.ruleId);

    const { scope, reason, method } = await resolveScopeAndReason(values, io);
    if (scope.scope === 'permanent') {
      await confirmPermanent(io, entry.maskedValue, values.yes === true);
    }
    // The grant is created FROM THE LEDGER ENTRY — the fingerprint was
    // computed when the hook blocked; the raw value never enters this process.
    // With the reveal opt-in, the same ledger identity mints the stronger
    // capability: the value's pointer may then de-reference to raw for the
    // model, and — being strictly stronger — the grant suppresses too.
    const granted = await createGrant(db, {
      ...grant,
      ...(wantsReveal ? { capability: 'reveal_to_model' as const } : {}),
      ...scope,
      justification: reason,
      method,
      conditions,
      createdBy: resolveCreatedBy(),
      createdVia: 'cli-approve',
    });
    printGranted(io, granted);
    if (wantsReveal) {
      io.out(
        'While this grant is active the model can receive this value in RAW form at tool boundaries; every crossing is audited.\n',
      );
    }
    io.out('Resubmit the blocked prompt — it will now pass.\n');
  } finally {
    db.close();
  }
}

// ---------------------------------------------------------------------------
// add — grant for a value supplied out-of-band (stdin / hidden prompt)
// ---------------------------------------------------------------------------

// Read the value (never from argv), verify it actually triggers the rule, and
// reduce it to fingerprint + masked preview. The raw value stays inside this
// function: only the derived, non-reversible fields escape, and the local
// references are cleared before returning.
async function fingerprintForRule(
  ruleId: string,
  useStdin: boolean,
  dir: string,
  io: Prompter,
): Promise<{ valueFingerprint: string; keyVersion: number; maskedValue: string }> {
  let raw: string;
  if (useStdin) {
    // Trim ONLY the trailing newline — anything else may be part of the value.
    raw = (await io.readAllStdin()).replace(/\r?\n$/, '');
  } else if (io.isInteractive) {
    raw = await io.askHidden(`Value for ${ruleId} (hidden): `);
  } else {
    throw new Error(
      'no value: pipe it with --stdin (aka exception add --rule <id> --stdin < file) or run on a terminal for a hidden prompt',
    );
  }
  if (raw.length === 0) throw new Error('empty value — nothing to except');

  // The grant must bind to something the engine would actually detect under
  // this rule, or it would never apply at enforcement time.
  const matches = scan(raw);
  const ruleMatches = matches.filter((m) => m.ruleId === ruleId);
  if (ruleMatches.length === 0) {
    const others = [...new Set(matches.map((m) => m.ruleId))];
    const hint =
      others.length > 0
        ? ` The value DOES match: ${others.join(', ')} — did you mean one of those?`
        : '';
    throw new Error(
      `value does not match rule ${ruleId}; a grant for it would never apply.${hint}`,
    );
  }
  const spans = [...new Set(ruleMatches.map((m) => m.rawMatch))];
  const first = spans[0];
  if (spans.length > 1 || first === undefined) {
    throw new Error(
      `the input contains ${String(spans.length)} distinct values matching rule ${ruleId} — supply exactly one`,
    );
  }
  if (first !== raw) {
    io.out(
      'Note: the grant binds to the detected span (invisible padding ignored), not the whole input.\n',
    );
  }

  const key = loadOrCreateFingerprintKey(dir);
  const result = {
    valueFingerprint: fingerprintValue(key, first),
    keyVersion: key.version,
    maskedValue: maskMatch(first),
  };
  // `raw` goes out of scope here — only the non-reversible fields survive.
  return result;
}

async function runAdd(argv: string[], io: Prompter): Promise<void> {
  let values;
  try {
    ({ values } = parseArgs({
      args: argv,
      options: {
        ...HOME_OPTION,
        ...SCOPE_OPTIONS,
        ...REPO_OPTIONS,
        rule: { type: 'string' },
        stdin: { type: 'boolean' },
      },
    }));
  } catch (err) {
    // parseArgs echoes the offending argument in its message — if someone
    // passed the secret as a positional it is already in shell history and
    // `ps`, but it must NOT also be re-echoed to stderr by us.
    if ((err as { code?: string }).code === 'ERR_PARSE_ARGS_UNEXPECTED_POSITIONAL') {
      throw new Error(
        'unexpected argument — values are never accepted on the command line; pipe with --stdin or use the hidden prompt',
        { cause: err },
      );
    }
    throw err;
  }
  if (values.help) {
    io.out(VERB_HELP.add ?? '');
    return;
  }
  const ruleId = values.rule;
  if (ruleId === undefined || ruleId === '') {
    throw new Error('--rule <ruleId> is required (e.g. secrets/aws-access-key)');
  }
  ensurePacks();
  const rule = getLoadedRules().find((r) => r.id === ruleId);
  if (!rule) {
    const known = getLoadedRules()
      .map((r) => r.id)
      .join(', ');
    throw new Error(`unknown rule '${ruleId}' — known rules: ${known}`);
  }

  const conditions = repoConditions(
    values,
    () => resolveRepoAttribution(process.cwd()).scopeKey ?? null,
    'the working directory is not inside a git repository with a remote, so --this-repo has nothing to scope to — name one with --repo <repository>',
  );
  if (isKeywordRule(rule)) io.out(`Note: ${KEYWORD_GRANT_NOTE}\n`);

  const dir = dataDir(homeBase(values.home));
  const grant = await fingerprintForRule(ruleId, values.stdin === true, dir, io);
  const { scope, reason, method } = await resolveScopeAndReason(values, io);
  if (scope.scope === 'permanent') {
    await confirmPermanent(io, grant.maskedValue, values.yes === true);
  }

  const db = openLocalDatabase(dir);
  try {
    const granted = await createGrant(db, {
      ruleId,
      category: rule.category,
      ...grant,
      ...scope,
      justification: reason,
      method,
      conditions,
      createdBy: resolveCreatedBy(),
      createdVia: 'cli-add',
    });
    printGranted(io, granted);
  } finally {
    db.close();
  }
}

// ---------------------------------------------------------------------------
// list / show
// ---------------------------------------------------------------------------

async function runList(argv: string[], io: Prompter): Promise<void> {
  const { values } = parseArgs({
    args: argv,
    options: { ...HOME_OPTION, all: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } },
  });
  if (values.help) {
    io.out(VERB_HELP.list ?? '');
    return;
  }
  const includeTerminal = values.all === true;
  const db = openLocalDatabase(dataDir(homeBase(values.home)));
  try {
    const exceptions = await db.exceptions.list({ includeTerminal });
    if (exceptions.length === 0) {
      if (includeTerminal) {
        io.out('No exceptions recorded.\n');
        return;
      }
      // An empty ACTIVE list with retained terminal rows reads like data loss
      // ("where did my exception go?") — say where they went.
      const terminal = (await db.exceptions.list({ includeTerminal: true })).length;
      io.out(
        terminal > 0
          ? `No active exceptions (${String(terminal)} consumed/expired/revoked — 'aka exception list --all' to view).\nJust got blocked? Run 'aka exception approve'.\n`
          : `No active exceptions. Just got blocked? Run 'aka exception approve'.\n`,
      );
      return;
    }
    const headers = ['ID', 'RULE', 'VALUE', 'SCOPE', 'EXPIRES', 'USES', 'CREATED BY'];
    const anyNarrowed = exceptions.some((ex) => ex.conditions !== null);
    if (anyNarrowed) headers.push('APPLIES');
    if (includeTerminal) headers.push('STATE');
    const rows = exceptions.map((ex) => {
      const state = stateOf(ex);
      const row = [
        shortId(ex.id),
        ex.ruleId,
        // A reveal grant is strictly stronger than a plain suppression: while
        // it is active the model can receive this value's RAW form at tool
        // boundaries. Tag the row so it reads differently from a suppress-only
        // grant. The value stays masked — the list never shows raw values.
        ex.capability === 'reveal_to_model'
          ? `${ex.maskedValue} · REVEALS-TO-MODEL`
          : ex.maskedValue,
        ex.scope,
        // An expiry countdown is meaningless once the budget/revocation ended
        // the grant ("consumed · expires in 24m" reads as a contradiction);
        // 'expired' keeps its timestamp — when it lapsed IS the information.
        state === 'consumed' || state === 'revoked' ? '—' : formatRelative(ex.expiresAt),
        ex.maxUses !== null ? `${String(ex.useCount)}/${String(ex.maxUses)}` : String(ex.useCount),
        ex.createdBy,
      ];
      if (anyNarrowed) row.push(exceptionAppliesWhere(ex.conditions));
      if (includeTerminal) row.push(state);
      return row;
    });
    io.out(renderTable(headers, rows));
  } finally {
    db.close();
  }
}

// Prefix lookup shared by show/revoke; maps the repository's tagged errors to
// user-facing messages.
async function findByPrefix(db: LocalDatabase, prefix: string): Promise<DetectionException> {
  let found: DetectionException | undefined;
  try {
    found = await db.exceptions.getByIdPrefix(prefix);
  } catch (err) {
    if ((err as { code?: string }).code === 'ambiguous-exception-id') {
      throw new Error('ambiguous id, be more specific', { cause: err });
    }
    throw err;
  }
  if (!found) {
    throw new Error(`no exception matches '${prefix}' — see 'aka exception list --all'`);
  }
  return found;
}

const SHOWN_EXCEPTED_HITS = 10;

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
  if (prefix === undefined) throw new Error('usage: aka exception show <id>');
  const db = openLocalDatabase(dataDir(homeBase(values.home)));
  try {
    const ex = await findByPrefix(db, prefix);
    // Severity is derivable when the rule is in the loaded packs; the stored
    // category is the fallback for rules this build does not carry.
    ensurePacks();
    const rule = getLoadedRules().find((r) => r.id === ex.ruleId);
    const ruleLine = rule
      ? `${ex.ruleId} (${ex.category} · ${rule.severity})`
      : `${ex.ruleId} (${ex.category})`;
    const label = (name: string): string => `  ${name.padEnd(10)}`;
    // The keyed fingerprint is a correlation key and is never printed, not
    // even a fragment — the grant is identified by its id, the value by its
    // masked preview. The key version stays: it says whether the grant is
    // still matchable after a rotation.
    const lines = [
      `${label('Id')}${shortId(ex.id)}`,
      `${label('Rule')}${ruleLine}`,
      `${label('Value')}${ex.maskedValue} (fingerprint key v${String(ex.keyVersion)})`,
      `${label('Scope')}${scopeSummary(ex)}${ex.maxUses !== null ? ` · max ${String(ex.maxUses)} use${ex.maxUses === 1 ? '' : 's'}` : ''}`,
      `${label('Applies')}${exceptionAppliesWhere(ex.conditions)}`,
      `${label('Reason')}"${ex.justification}"`,
      `${label('Created')}${formatTimestamp(ex.createdAt)} by ${ex.createdBy} via ${viaLabel(ex.createdVia)}`,
      `${label('Used')}${
        ex.useCount === 0
          ? 'never'
          : `${String(ex.useCount)} time${ex.useCount === 1 ? '' : 's'}${ex.lastUsedAt !== null ? ` · last ${formatTimestamp(ex.lastUsedAt)}` : ''}`
      }`,
    ];
    if (ex.revokedAt !== null) {
      lines.push(
        `${label('Revoked')}${formatTimestamp(ex.revokedAt)} by ${ex.revokedBy ?? 'unknown'}${ex.revokeReason !== null && ex.revokeReason !== '' ? ` — "${ex.revokeReason}"` : ''}`,
      );
    }
    const hits = db.exceptedHits.listForException(ex.id, SHOWN_EXCEPTED_HITS);
    if (hits.length > 0) {
      lines.push('', '  Recent matches (not counted as findings)');
      for (const hit of hits) {
        const where = hit.line === undefined ? '' : ` · line ${String(hit.line)}`;
        lines.push(`    ${formatTimestamp(hit.detectedAt)}  ${hit.maskedMatch}${where}`);
      }
    }
    io.out(`${lines.join('\n')}\n`);
  } finally {
    db.close();
  }
}

// ---------------------------------------------------------------------------
// revoke / rotate-key
// ---------------------------------------------------------------------------

async function runRevoke(argv: string[], io: Prompter): Promise<void> {
  const { values, positionals } = parseArgs({
    args: argv,
    options: {
      ...HOME_OPTION,
      reason: { type: 'string' },
      yes: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
    allowPositionals: true,
  });
  if (values.help) {
    io.out(VERB_HELP.revoke ?? '');
    return;
  }
  const prefix = positionals[0];
  if (prefix === undefined) throw new Error('usage: aka exception revoke <id> [--reason "<why>"]');
  const db = openLocalDatabase(dataDir(homeBase(values.home)));
  try {
    const ex = await findByPrefix(db, prefix);
    if (ex.revokedAt !== null) {
      throw new Error(
        `exception ${shortId(ex.id)} is already revoked (${formatTimestamp(ex.revokedAt)})`,
      );
    }
    io.out(`Revoking ${shortId(ex.id)}  ${ex.ruleId}  ${ex.maskedValue}  ${scopeSummary(ex)}\n`);
    if (values.yes !== true) {
      if (!io.isInteractive) {
        throw new Error('pass --yes to revoke non-interactively');
      }
      const answer = await io.ask('Revoke this exception? [y/N]: ');
      if (!/^y(es)?$/i.test(answer.trim())) {
        io.out('Aborted — nothing revoked.\n');
        return;
      }
    }
    const revoked = await db.exceptions.revoke(ex.id, resolveCreatedBy(), values.reason);
    if (!revoked) {
      throw new Error(`exception ${shortId(ex.id)} is already revoked`);
    }
    io.out(`Revoked ${shortId(ex.id)} — ${ex.ruleId} ${ex.maskedValue} no longer applies.\n`);
  } finally {
    db.close();
  }
}

/**
 * Blocked-ledger rows a rotation would take something from: the ones still
 * matchable under the CURRENT key.
 *
 * Two choices here are load-bearing and are what the rotate disclosure rests on.
 * The window is the ledger's whole RETENTION (a day), not `recentBlocked`'s
 * 30-minute default — the default is the `approve` picker's lookback, and
 * counting a one-way action's cost over it would understate it by the better
 * part of a day. And a row recorded under an older key (or under one that is
 * now missing or unreadable) is already unapprovable, so counting it would
 * overstate the loss; `isMatchableUnder` is the same predicate every approve
 * surface refuses on, so the number and the rows a user can act on agree.
 *
 * An unreadable key is not a reason to fail the rotation — it yields zero,
 * which is true: nothing can be matched right now either way. That fallback is
 * load-bearing rather than defensive: the read sits between the preamble and
 * the confirm prompt, so an escaping throw lands ABOVE the rotate step that
 * composes the recovery guidance. The preamble and the permanent-grant list
 * have already printed and are not at risk; what a throw costs is the ledger
 * disclosure below, and then the hint — leaving a bare parse or errno error in
 * their place. Since the two hints say opposite things about the same file,
 * losing them is worse than losing a count.
 * cli/test/commands/exception.test.ts pins both fault cases against that.
 */
async function countApprovableBlocked(db: LocalDatabase, dir: string): Promise<number> {
  const key = ((): FingerprintKeyState => {
    try {
      return keyStateOf(readFingerprintKey(dir));
    } catch {
      return { status: 'unreadable' };
    }
  })();
  const rows = await db.exceptions.recentBlocked(BLOCKED_DETECTIONS_RETENTION_MS);
  return rows.filter((row) => isMatchableUnder(row.keyVersion, key)).length;
}

async function runRotateKey(argv: string[], io: Prompter): Promise<void> {
  const { values } = parseArgs({
    args: argv,
    options: { ...HOME_OPTION, yes: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } },
  });
  if (values.help) {
    io.out(VERB_HELP['rotate-key'] ?? '');
    return;
  }
  const dir = dataDir(homeBase(values.home));
  const db = openLocalDatabase(dir);
  try {
    io.out(
      `Rotating the fingerprint key invalidates EVERY existing exception grant:\nfingerprints cannot be re-keyed (raw values are never stored), so grants\nwritten under the old key simply stop matching. They remain listed for audit.\n`,
    );
    const permanents = (await db.exceptions.list()).filter((ex) => ex.scope === 'permanent');
    if (permanents.length > 0) {
      io.out('Active PERMANENT exceptions that will stop matching (re-approve deliberately):\n');
      for (const ex of permanents) {
        io.out(`  ${shortId(ex.id)}  ${ex.ruleId}  ${ex.maskedValue}\n`);
      }
    }
    // The grants above are only half of what rotation invalidates: the
    // blocked-detections ledger holds keyed fingerprints too, is retained a day,
    // and so routinely outlives a rotation. Stated UNCONDITIONALLY, count or no
    // count — the ledger refills within minutes, so a caveat shown only
    // sometimes reads as one that only sometimes applies. Same sentence the
    // dashboard's rotate dialog shows, from the one copy in @akasecurity/schema.
    // Its own paragraph, and left for the terminal to wrap: the dialog gives it
    // a panel of its own, and run together with the grant list above it reads as
    // a footnote to that list rather than the second thing rotation invalidates.
    io.out(`\n${rotationBlockedLedgerNote(await countApprovableBlocked(db, dir))}\n\n`);
    if (values.yes !== true) {
      if (!io.isInteractive) {
        throw new Error('pass --yes to rotate non-interactively');
      }
      const answer = await io.ask('Rotate the key now? [y/N]: ');
      if (!/^y(es)?$/i.test(answer.trim())) {
        io.out('Aborted — key unchanged.\n');
        return;
      }
    }
    let next: FingerprintKey;
    try {
      next = rotateFingerprintKey(dir);
    } catch (err) {
      // An unusable key file must not print a stack trace — surface the reason
      // with a way forward matched to it. (Grants under a corrupt key already
      // cannot match; a key that is merely unreadable must NOT be deleted.)
      const message = err instanceof Error ? err.message : String(err);
      throw new Error(`cannot rotate: ${message}\n${keyAccessHint(err, dir)}`, { cause: err });
    }
    io.out(
      `Fingerprint key rotated — new key version v${String(next.version)}.\nExisting grants no longer match; re-approve deliberately where still needed.\n`,
    );
    // Grants invalidate by design; vault entries must NOT. Re-key their
    // fingerprints under the new epoch so dedup keeps finding stored values —
    // otherwise a re-detected value fingerprints under the new key, misses its
    // row, and mints a second pointer for the same secret. Best-effort: a
    // partial refresh degrades to skipped rows resolving under their old
    // epoch, so a fault here must not fail the rotation that already happened.
    //
    // Best-effort is not the same as silent, and the success line alone cannot
    // carry the difference: printed only when something moved, it leaves "the
    // vault was empty" and "every row failed" looking identical — both print
    // nothing. So the shortfall is read off the pass's own denominator and
    // stated separately, on top of whatever moved.
    try {
      const base = homeBase(values.home);
      const vault = new SecretVault({
        repo: db.secretVault,
        keys: createKeyProvider(readWorkspaceSettings(base).vaultKeyCustody, keysDir(base)),
        isConsented: () => isVaultConsentValid(readWorkspaceSettings(base).vaultConsent),
      });
      const { refreshed, skipped } = await vault.refreshFingerprints(next);
      if (refreshed > 0) {
        io.out(
          `Vault re-keyed — ${String(refreshed)} stored ${refreshed === 1 ? 'value follows' : 'values follow'} the new key; pointers are unchanged.\n`,
        );
      }
      const shortfall = vaultRefreshShortfallNote(refreshed, skipped);
      if (shortfall !== null) io.out(`Warning: ${shortfall}\n`);
    } catch {
      io.out(`Warning: ${VAULT_REFRESH_FAILED_NOTE}\n`);
    }
  } finally {
    db.close();
  }
}

// ---------------------------------------------------------------------------
// dispatch
// ---------------------------------------------------------------------------

const VERBS: Record<string, (argv: string[], io: Prompter) => Promise<void>> = {
  approve: runApprove,
  add: runAdd,
  list: runList,
  show: runShow,
  revoke: runRevoke,
  'rotate-key': runRotateKey,
};

/**
 * `aka exception <verb>` — manage detection exceptions (explicit, audited
 * bypasses of a block/redact for one specific detected value). The io seam is
 * injectable so tests script prompts; the default talks to the terminal.
 * Bare/unknown verbs print the task-oriented help rather than an error.
 */
export async function runException(
  argv: string[],
  io: Prompter = terminalPrompter(),
): Promise<void> {
  const [verb, ...rest] = argv;
  if (verb === undefined || verb === '-h' || verb === '--help') {
    io.out(EXCEPTION_HELP);
    return;
  }
  const handler = VERBS[verb];
  if (!handler) {
    io.out(EXCEPTION_HELP);
    return;
  }
  await handler(rest, io);
}
