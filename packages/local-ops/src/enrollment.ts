import { statSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';

import {
  addAttachmentScopeEntries,
  applyOnboarding,
  canonicalRepoUrl,
  dataDir as dataDirOf,
  defaultDataDir,
  enrollableRepoKey,
  forgetWorkAccounts,
  managedConnectionHold,
  managedScopedRefusal,
  markCodingAgentEntries,
  overlayManagedSettings,
  readBoundAttachedIdentity,
  readControlPlaneCredentialFile,
  readDetectedWebAccounts,
  readEffectiveSettings,
  readManagedSettings,
  removeAttachmentScopeEntries,
  respelledRepoKey,
  seedEnrolledCapturesOwed,
  settingsDir as settingsDirOf,
  turnWorkSubscriptionsOff,
  turnWorkSubscriptionsOn,
  typedRepoKey,
  UnreadableAttachmentScopeError,
} from '@akasecurity/persistence';
import { resolveRepoAttribution } from '@akasecurity/plugin-sdk';
import type {
  AccountPlanState,
  ClaudeCodeLoginState,
  ClaudeCodeLoginView,
  ClaudeLoginPaths,
  CodexLoginState,
  CodexLoginView,
} from '@akasecurity/plugin-sdk/account';
import { claudeCodeLoginView, codexHomeDir, codexLoginView } from '@akasecurity/plugin-sdk/account';
import type {
  AttachedCredentialAny,
  AttachedIdentity,
  CodingLoginPlan,
  CodingLoginStatus,
  ConnectionRefusal,
  ControlPlaneConnection,
  CredentialUnusableReason,
  DetectedCodingLogin,
  EnrollAccountInput,
  EnrollmentOverview,
  EnrollmentResult,
  EnrollRepositoryInput,
  ManagedSettings,
  UnenrollInput,
  WebAccountProvider,
  WorkspaceSettings,
} from '@akasecurity/schema';
import {
  AGENT_KEY_PREFIX,
  attachmentModeOf,
  AttachmentScopeEntry,
  connectionRefusalMessage,
  controlPlaneName,
  isAttached,
  isAttachmentScopeValid,
  isHistorySyncConsentValid,
  isScopeKeyEnrolled,
  isWebChatAccountGrantValid,
  normalizeWebAccountKey,
  parseAttachmentScope,
  parseWebAccountKey,
  WEB_ACCOUNT_PROVIDER,
  webChatCaptureOf,
  workSubscriptionsOn,
} from '@akasecurity/schema';

// The enrollment operations `aka enroll` / `aka unenroll` and the dashboard's
// Enrollment section share: which attachment can be enrolled into, the locked
// raw edit of the stored scope record, and, for the dashboard, the whole read
// and each edit as one call. Every edit changes this machine's settings and
// contacts nothing.

// ─── The attachment an enrollment edits ──────────────────────────────────────

/**
 * The attachment an enrollment edits, or why there is none.
 *
 * Read with the administrator's overlay applied: the endpoint in force is the
 * one every forward path reads, so it is the one the record must name. The
 * credential is read for that endpoint and must be a usable SCOPED one. A
 * machine-wide attachment sends activity from anywhere on the machine whatever
 * is enrolled, so an enrollment there would be a promise the forward paths do
 * not keep.
 *
 * `governed` is the administrator's refusal of a scoped attach, or null: where
 * it is non-null no message may offer `aka attach --scoped`.
 */
export type ScopedAttachment =
  | {
      kind: 'scoped';
      connection: ControlPlaneConnection;
      settings: WorkspaceSettings;
      credential: AttachedCredentialAny;
      governed: ConnectionRefusal | null;
    }
  | { kind: 'not-attached'; governed: ConnectionRefusal | null; hold: ConnectionRefusal | null }
  | {
      kind: 'credential-unusable';
      connection: ControlPlaneConnection;
      reason: CredentialUnusableReason;
      governed: ConnectionRefusal | null;
    }
  | {
      kind: 'machine-wide';
      connection: ControlPlaneConnection;
      governed: ConnectionRefusal | null;
    };

export function scopedAttachmentOf(
  base: string,
  managed: ManagedSettings | null,
): ScopedAttachment {
  const governed = managedScopedRefusal(base, managed);
  const { settings } = readEffectiveSettings(base, managed);
  if (!isAttached(settings) || settings.controlPlane === undefined) {
    const hold = governed === null ? null : managedConnectionHold(base, managed);
    return { kind: 'not-attached', governed, hold };
  }
  const connection = settings.controlPlane;
  const read = readControlPlaneCredentialFile(settingsDirOf(base), connection);
  if (!read.usable) {
    return { kind: 'credential-unusable', connection, reason: read.reason, governed };
  }
  if (attachmentModeOf(read.credential) !== 'scoped') {
    return { kind: 'machine-wide', connection, governed };
  }
  return { kind: 'scoped', connection, settings, credential: read.credential, governed };
}

// ─── The locked raw edit ─────────────────────────────────────────────────────

/** Thrown inside the settings lock when the endpoint in force moved; nothing is written. */
class AttachmentMoved extends Error {}

export type ScopeEdit =
  | { kind: 'saved'; changed: readonly string[]; committed: WorkspaceSettings }
  | { kind: 'unreadable' }
  | { kind: 'moved' }
  | { kind: 'failed' };

/**
 * One raw edit of the stored scope record, inside the settings lock.
 *
 * The updater is handed the user's OWN file, not the settings in force, so the
 * endpoint the record is bound to is re-derived there with the overlay the
 * pre-flight read applied. If it no longer matches the endpoint checked before
 * the write (a re-attach elsewhere landed in between), the updater throws and
 * nothing is written: the record must not be rebound to a deployment the
 * credential check never saw.
 *
 * The credential is read again there too, and must still be usable and scoped:
 * a machine-wide re-attach to the same endpoint changes nothing the endpoint
 * check can see.
 *
 * A list that names this endpoint but that this version cannot read is not
 * added to (see UnreadableAttachmentScopeError): the check is the updater's own,
 * inside the lock, because the record can change before the lock is taken.
 *
 * Returns the identities the edit changed and the settings as written, overlay
 * applied, or why nothing was written. Never throws.
 */
export function editAttachmentScope(
  base: string,
  managed: ManagedSettings | null,
  endpoint: string,
  change: (raw: unknown) => { next: unknown; changed: readonly string[] },
): ScopeEdit {
  let changed: readonly string[] = [];
  try {
    const written = applyOnboarding(
      (current) => {
        const inForce = overlayManagedSettings(current, managed).controlPlane;
        if (inForce?.endpoint !== endpoint) throw new AttachmentMoved();
        const read = readControlPlaneCredentialFile(settingsDirOf(base), inForce);
        if (!read.usable || attachmentModeOf(read.credential) !== 'scoped') {
          throw new AttachmentMoved();
        }
        const result = change(current.attachmentScope);
        changed = result.changed;
        return result.changed.length === 0 ? {} : { attachmentScope: result.next };
      },
      base,
      managed,
    );
    return { kind: 'saved', changed, committed: overlayManagedSettings(written, managed) };
  } catch (err) {
    if (err instanceof UnreadableAttachmentScopeError) return { kind: 'unreadable' };
    return { kind: err instanceof AttachmentMoved ? 'moved' : 'failed' };
  }
}

// ─── Entries ─────────────────────────────────────────────────────────────────

/**
 * The bound `AttachmentScopeEntry.label` carries (`printable(80)`), used only to
 * cut a slug to fit. The schema itself still decides: if its bound ever drops
 * below this, a cut label fails the check below and is omitted rather than
 * stored.
 */
const LABEL_MAX_LENGTH = 80;

/**
 * The label an enrollment gets when the user names none: the repository's slug,
 * cut by whole characters to the longest prefix the label bound allows, and
 * kept only when the schema's label rule accepts it.
 */
export function defaultEnrollmentLabel(slug: string | undefined): string | undefined {
  if (slug === undefined) return undefined;
  let label = '';
  for (const character of slug) {
    if (label.length + character.length > LABEL_MAX_LENGTH) break;
    label += character;
  }
  return label !== '' && AttachmentScopeEntry.shape.label.safeParse(label).success
    ? label
    : undefined;
}

/**
 * The entry an enrollment stores, as the schema reads it back, or `undefined`
 * when the schema would drop it (a key or label it refuses, or a time that is
 * not a date). `Date.prototype.toISOString` throws for an invalid date, so that
 * case is handed to the schema as an empty time instead.
 */
export function enrollmentEntryOf(
  identity: { kind: AttachmentScopeEntry['kind']; key: string; label: string | undefined },
  when: Date,
): AttachmentScopeEntry | undefined {
  const parsed = AttachmentScopeEntry.safeParse({
    kind: identity.kind,
    identity: identity.key,
    ...(identity.label === undefined ? {} : { label: identity.label }),
    enrolledAt: Number.isNaN(when.getTime()) ? '' : when.toISOString(),
  });
  return parsed.success ? parsed.data : undefined;
}

/**
 * The label an account entry carries: the site it signs in to. Total over the
 * providers, so one added to the schema fails to compile here until it is named.
 */
export const ACCOUNT_ENTRY_LABELS: Record<WebAccountProvider, string> = {
  [WEB_ACCOUNT_PROVIDER.Claude]: 'Claude account (Claude Code and claude.ai)',
  [WEB_ACCOUNT_PROVIDER.ChatGpt]: 'ChatGPT workspace (Codex)',
};

/**
 * Whether the stored list for this deployment holds `key` as an account entry that
 * covers the coding-agent sessions signed in to it: Claude Code for a claude key,
 * Codex threads for a chatgpt key.
 */
export function holdsCodingAccount(
  settings: WorkspaceSettings,
  endpoint: string,
  key: string,
): boolean {
  const { attachmentScope } = settings;
  if (!isAttachmentScopeValid(attachmentScope, endpoint)) return false;
  return (
    parseAttachmentScope(attachmentScope)?.entries.some(
      (entry) => entry.kind === 'account' && entry.identity === key && entry.codingAgents === true,
    ) ?? false
  );
}

// ─── The coding-agent logins signed in now ───────────────────────────────────

/**
 * Each Claude Code state of a login that names an organization: only whether the
 * login counts, never why.
 */
export const CLAUDE_CODE_LOGIN_STATUS: Record<
  ClaudeCodeLoginState,
  Exclude<CodingLoginStatus, 'none'>
> = {
  manual: 'enrolled',
  remembered: 'validated',
  'would-validate': 'would-validate',
  off: 'off',
  'cap-reached': 'not-recognised',
  email: 'not-recognised',
  plan: 'not-recognised',
  'plan-unconfirmed': 'not-recognised',
  'plan-stale': 'not-recognised',
  'env-mismatch': 'not-recognised',
  veto: 'not-recognised',
  'attached-user-unknown': 'not-recognised',
  'signed-out': 'not-recognised',
  absent: 'not-recognised',
  unreadable: 'not-recognised',
};

/** Each Claude Code state, in a few words, for the user's own screen. */
export const CLAUDE_CODE_LOGIN_TEXT: Record<ClaudeCodeLoginState, string> = {
  manual: 'enrolled',
  remembered: 'validated automatically',
  'would-validate': 'would validate',
  off: 'would validate, but work subscriptions are off on this device',
  'cap-reached':
    'would validate, but this device already recognises as many work accounts as it keeps',
  email: 'a different email than the AKA user who attached this device',
  plan: 'not a Team or Enterprise plan',
  'plan-unconfirmed': 'plan not shown — `aka enroll --account` enrolls it by hand',
  'plan-stale': 'plan not confirmed for this organization',
  'env-mismatch': "the desktop app names another login than Claude Code's login file",
  veto: 'an API key or another provider is in use',
  'attached-user-unknown': 'not checked until this device knows which AKA user attached it',
  'signed-out': 'not signed in',
  absent: 'login file not found',
  unreadable: 'login file could not be read',
};

/** Each Codex state of a login that names a workspace: only whether it counts. */
export const CODEX_LOGIN_STATUS: Record<CodexLoginState, Exclude<CodingLoginStatus, 'none'>> = {
  manual: 'enrolled',
  remembered: 'validated',
  'would-validate': 'would-validate',
  off: 'off',
  'cap-reached': 'not-recognised',
  email: 'not-recognised',
  plan: 'not-recognised',
  'plan-unconfirmed': 'not-recognised',
  veto: 'not-recognised',
  'attached-user-unknown': 'not-recognised',
  absent: 'not-recognised',
  unreadable: 'not-recognised',
};

/**
 * Each Codex state, in a few words. `absent` covers a Codex home that cannot be
 * used as well as a missing login file. While a key, a token or a gateway is set,
 * a login file that is missing or is not a ChatGPT login reads as `veto`.
 */
export const CODEX_LOGIN_TEXT: Record<CodexLoginState, string> = {
  manual: 'enrolled',
  remembered: 'validated automatically',
  'would-validate': 'would validate',
  off: 'would validate, but work subscriptions are off on this device',
  'cap-reached': 'would validate, but this device already recognises the most it keeps',
  email: 'a different email than the AKA user who attached this device',
  plan: 'not a workspace plan',
  'plan-unconfirmed': 'plan not shown — enroll it by hand if this is a work subscription',
  veto: 'an API key or another provider is in use',
  'attached-user-unknown': 'not checked until this machine syncs',
  absent: 'no login file',
  unreadable: 'not a ChatGPT login this device can read',
};

const PLAN_OF: Record<AccountPlanState, CodingLoginPlan> = {
  company: 'work',
  other: 'personal',
  absent: 'unknown',
};

/** The states that mean no login is there at all, rather than one AKA cannot use. */
const NO_LOGIN: ReadonlySet<ClaudeCodeLoginState | CodexLoginState> = new Set([
  'absent',
  'signed-out',
]);

function detectedLogin(
  view: ClaudeCodeLoginView | CodexLoginView,
  status: CodingLoginStatus,
  detail: string,
): DetectedCodingLogin {
  return {
    ...(view.key === undefined ? {} : { key: view.key }),
    status:
      view.key === undefined ? (NO_LOGIN.has(view.state) ? 'none' : 'not-recognised') : status,
    plan: PLAN_OF[view.planState ?? 'absent'],
    detail,
  };
}

// ─── The dashboard's read and edits ──────────────────────────────────────────

/** What the dashboard's enrollment calls read from outside, injectable so tests drive them. */
export interface EnrollmentDeps {
  /** The AKA home. Defaults to ~/.aka. */
  base?: string | undefined;
  /** The administrative overlay. `null` means unmanaged; leaving it out reads the real one. */
  managed?: ManagedSettings | null | undefined;
  now?: (() => Date) | undefined;
  /** Where Claude Code keeps its login and settings files. Leaving it out reads the real ones. */
  claudePaths?: ClaudeLoginPaths | undefined;
  /** Codex's home directory. Leaving it out reads the one Codex itself resolves. */
  codexHome?: string | undefined;
  /** Where a relative folder is resolved, and the project Claude Code's settings are read for. */
  cwd?: string | undefined;
}

interface Ready {
  base: string;
  managed: ManagedSettings | null;
  target: Extract<ScopedAttachment, { kind: 'scoped' }>;
  name: string;
  deps: EnrollmentDeps;
}

const UNAVAILABLE_ERRORS: Record<Exclude<ScopedAttachment['kind'], 'scoped'>, string> = {
  'not-attached':
    'This machine is not attached to a deployment, so there is nothing to enroll with.',
  'credential-unusable':
    'The stored credential for this deployment cannot be used. Re-attach this machine as a personal device, then enroll again.',
  'machine-wide':
    'This machine is attached machine-wide, so activity from anywhere on it is sent and nothing is enrolled. Re-attach it as a personal device to send only what you enroll.',
};

/** The first sentence of each refusal, said where an administrator governs the connection. */
const GOVERNED_LEADS: Record<Exclude<ScopedAttachment['kind'], 'scoped'>, string> = {
  'not-attached':
    'This machine is not attached to a deployment, so there is nothing to enroll with.',
  'credential-unusable': 'The stored credential for this deployment cannot be used.',
  'machine-wide':
    'This machine is attached machine-wide, so activity from anywhere on it is sent and nothing is enrolled.',
};

/**
 * The administrator's refusal that explains a machine with nothing to enroll
 * into, or null when none governs it. A machine held standalone is told about
 * the hold, not that it stays attached machine-wide.
 */
function governingRefusal(
  target: Exclude<ScopedAttachment, { kind: 'scoped' }>,
): ConnectionRefusal | null {
  if (target.governed === null) return null;
  return target.kind === 'not-attached' && target.hold?.reason === 'held-standalone'
    ? target.hold
    : target.governed;
}

function prepare(deps: EnrollmentDeps): Ready | { error: string } {
  const base = deps.base ?? defaultDataDir();
  const managed = deps.managed === undefined ? readManagedSettings() : deps.managed;
  const target = scopedAttachmentOf(base, managed);
  if (target.kind !== 'scoped') {
    const refusal = governingRefusal(target);
    return {
      error:
        refusal === null
          ? UNAVAILABLE_ERRORS[target.kind]
          : `${GOVERNED_LEADS[target.kind]} ${connectionRefusalMessage(refusal)}`,
    };
  }
  return { base, managed, target, name: controlPlaneName(target.connection), deps };
}

const nowOf = (deps: EnrollmentDeps): Date => (deps.now ?? (() => new Date()))();

function heldIdentityOf(ready: Ready): AttachedIdentity | undefined {
  return readBoundAttachedIdentity(
    dataDirOf(ready.base),
    ready.target.connection.endpoint,
    ready.target.credential,
  );
}

function workingDir(deps: EnrollmentDeps): string {
  return deps.cwd ?? homedir();
}

function claudeCodeNow(
  ready: Ready,
  identity: AttachedIdentity | undefined = heldIdentityOf(ready),
): ClaudeCodeLoginView {
  return claudeCodeLoginView({
    identity,
    scope: ready.target.settings.attachmentScope,
    endpoint: ready.target.connection.endpoint,
    cwd: workingDir(ready.deps),
    paths: ready.deps.claudePaths ?? {},
  });
}

function codexNow(
  ready: Ready,
  identity: AttachedIdentity | undefined = heldIdentityOf(ready),
): CodexLoginView {
  return codexLoginView({
    identity,
    scope: ready.target.settings.attachmentScope,
    endpoint: ready.target.connection.endpoint,
    codexHome: 'codexHome' in ready.deps ? ready.deps.codexHome : codexHomeDir(),
  });
}

/**
 * The Enrollment section's whole read: what is enrolled, whether work
 * subscriptions are recognised, and what is detected on this machine. Writes
 * nothing. Never throws for a machine that cannot enroll: it says why instead.
 */
export function readEnrollmentOverview(deps: EnrollmentDeps = {}): EnrollmentOverview {
  const base = deps.base ?? defaultDataDir();
  const managed = deps.managed === undefined ? readManagedSettings() : deps.managed;
  const target = scopedAttachmentOf(base, managed);
  if (target.kind !== 'scoped') {
    const refusal = governingRefusal(target);
    return {
      available: false,
      reason: target.kind,
      governed: target.governed !== null,
      ...(refusal === null ? {} : { governedMessage: connectionRefusalMessage(refusal) }),
    };
  }
  const ready: Ready = { base, managed, target, name: controlPlaneName(target.connection), deps };
  const { settings, connection } = target;
  const scope = settings.attachmentScope;
  const valid = isAttachmentScopeValid(scope, connection.endpoint);
  const stored = valid ? (parseAttachmentScope(scope)?.entries ?? []) : [];
  // Each identity once, the first as stored: a list edited by hand, or by
  // another version, can hold one twice.
  const entries = stored.filter(
    (entry, index) =>
      stored.findIndex(
        (other) => other.kind === entry.kind && other.identity === entry.identity,
      ) === index,
  );
  // A record naming this deployment that does not parse is a list this version
  // cannot read, not an empty one.
  const listUnreadable =
    !valid &&
    typeof scope === 'object' &&
    scope !== null &&
    'endpoint' in scope &&
    scope.endpoint === connection.endpoint;
  const on = workSubscriptionsOn(scope);
  const identity = heldIdentityOf(ready);
  const webAccountsRecorded = isWebChatAccountGrantValid(webChatCaptureOf(settings));
  // Read once: both logins are checked against the same record.
  const claude = claudeCodeNow(ready, identity);
  const codex = codexNow(ready, identity);
  return {
    available: true,
    deployment: ready.name,
    entries,
    listUnreadable,
    workSubscriptions: on,
    recognitionLocked: target.governed !== null,
    learnedWorkAccounts: on
      ? (identity?.workAccounts.map((account) => account.identity) ?? [])
      : [],
    webAccountsRecorded,
    detectedWebAccounts: webAccountsRecorded
      ? readDetectedWebAccounts(dataDirOf(base)).map((account) => ({
          identity: account.identity,
          lastSeenAt: account.lastSeenAt,
          enrolled: isScopeKeyEnrolled(settings, account.identity),
        }))
      : [],
    claudeCode: detectedLogin(
      claude,
      CLAUDE_CODE_LOGIN_STATUS[claude.state],
      CLAUDE_CODE_LOGIN_TEXT[claude.state],
    ),
    codex: detectedLogin(codex, CODEX_LOGIN_STATUS[codex.state], CODEX_LOGIN_TEXT[codex.state]),
    historySync: isHistorySyncConsentValid(settings.historySyncConsent, connection.endpoint),
  };
}

const EDIT_ERRORS: Record<'unreadable' | 'moved' | 'failed', string> = {
  unreadable:
    'This version of AKA cannot read the list enrolled with this deployment, so nothing was changed. A newer version may have written it.',
  moved:
    "This machine's attachment changed while that was being saved, so nothing was changed. Reload and try again.",
  failed:
    "Could not save that, so nothing was changed. If another program is changing AKA's settings right now, try again.",
};

/** What becomes of what was recorded before the enrollment, said only as far as it is true. */
function earlierActivityLine(
  ready: Ready,
  committed: WorkspaceSettings,
  added: readonly string[],
): string {
  if (!isHistorySyncConsentValid(committed.historySyncConsent, committed.controlPlane?.endpoint)) {
    return ' Nothing recorded before now is sent, apart from captures a live send could not deliver since this machine attached; sharing Unsent activity sends the rest.';
  }
  const queued = seedEnrolledCapturesOwed(dataDirOf(ready.base), added);
  if (queued === undefined || queued === 0) return '';
  return ` Queued ${queued.toLocaleString('en-US')} earlier ${queued === 1 ? 'capture' : 'captures'} to send.`;
}

function finishEnroll(
  ready: Ready,
  edit: ScopeEdit,
  what: string,
  seed: boolean,
  markedInPlace = false,
): EnrollmentResult {
  if (edit.kind !== 'saved') return { ok: false, error: EDIT_ERRORS[edit.kind] };
  if (edit.changed.length === 0) {
    return {
      ok: true,
      message: `${what} is already enrolled with ${ready.name}; nothing changed.`,
    };
  }
  if (markedInPlace) {
    // Its chats, and the captures they had recorded, were enrolled the first
    // time; only the coding-agent sessions are added, so nothing is queued.
    return {
      ok: true,
      message: `${what} was enrolled for its claude.ai chats; it now also covers Claude Code sessions.`,
    };
  }
  return {
    ok: true,
    message:
      `Enrolled ${what}. Its activity is sent to ${ready.name} from now on.` +
      (seed ? earlierActivityLine(ready, edit.committed, edit.changed) : ''),
  };
}

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Whether `typed` is a clone URL for a repository kept at the top of its host:
 * one path segment after the host, as in `git@git.example.com:payments.git`.
 *
 * The two-segment rule refuses such a key by name, because from the text alone
 * it cannot be told from an owner (`https://github.com/acme` keys the same way).
 * So this answers only where the text cannot be an owner's page: an scp, ssh://
 * or other non-web address, or an http(s) address that ends in `.git`. A bare
 * http(s) address with one path segment may be an owner and is not taken for a
 * repository. The checkout of such a repository resolves its key for itself,
 * which is where it is enrolled. Pure.
 */
export function namesTopOfHostRepository(typed: string): boolean {
  const key = canonicalRepoUrl(typed);
  if (key?.split('/').length !== 2) return false;
  return !/^https?:\/\//i.test(typed) || /\.git\/?$/i.test(typed);
}

/** The repository a folder is in, or the one a clone URL or key names. */
function repositoryOf(
  source: 'path' | 'repo',
  value: string,
  deps: EnrollmentDeps,
): { key: string; label: string | undefined } | { error: string } {
  const typed = value.trim();
  if (typed === '') {
    return { error: source === 'path' ? 'Enter a folder.' : 'Enter a clone URL or a key.' };
  }
  if (source === 'path') {
    const expanded =
      typed === '~' ? homedir() : typed.startsWith('~/') ? join(homedir(), typed.slice(2)) : typed;
    const dir = isAbsolute(expanded) ? expanded : resolve(workingDir(deps), expanded);
    const attribution = resolveRepoAttribution(dir, { cache: false });
    if (attribution.repo === undefined) return { error: `${dir} is not inside a git repository.` };
    if (attribution.scopeKey === undefined) {
      return {
        error: `The repository at ${dir} has no remote on a code host, so it has no key another machine shares, and it cannot be enrolled.`,
      };
    }
    return { key: attribution.scopeKey, label: defaultEnrollmentLabel(attribution.repo) };
  }
  if (
    typed.startsWith('/') ||
    typed.startsWith('~') ||
    typed.startsWith('.') ||
    /^[A-Za-z]:[\\/]/.test(typed)
  ) {
    return {
      error: `${typed} is a folder, not a repository key. Enroll it as a local folder instead.`,
    };
  }
  // A folder here is refused unless it is the checkout of the repository the
  // text names: a relative path can read as a key.
  const directory = resolve(workingDir(deps), typed);
  const accepted = typedRepoKey(typed);
  if (
    isDirectory(directory) &&
    (accepted === undefined ||
      resolveRepoAttribution(directory, { cache: false }).scopeKey !== accepted)
  ) {
    return {
      error: `${typed} is a folder on this machine, not a repository key. Enroll it as a local folder instead.`,
    };
  }
  if (accepted !== undefined) {
    return {
      key: accepted,
      label: defaultEnrollmentLabel(accepted.slice(accepted.lastIndexOf('/') + 1)),
    };
  }
  const respelled = respelledRepoKey(typed);
  if (respelled !== undefined) {
    return { error: `${typed} is not how that repository is keyed; its key is ${respelled}.` };
  }
  if (enrollableRepoKey(typed) !== undefined) {
    // Accepted only as a key whose host has no dot, which a relative path reads as too.
    return {
      error: `${typed} reads as a folder path, not a repository key: a key starts with its host, as in github.com/acme/payments-api. Enroll a folder as a local folder, or give the clone URL.`,
    };
  }
  if (namesTopOfHostRepository(typed)) {
    return {
      error: `${typed} names a repository kept at the top of its host. Such a repository is enrolled from inside its checkout: enroll that folder as a local folder.`,
    };
  }
  return {
    error: `${typed} does not name a repository that can be enrolled. Give its clone URL, or its key, as in github.com/acme/payments-api.`,
  };
}

/** `aka enroll [path]` / `aka enroll --repo <url | key>`, for the dashboard. */
export function enrollRepository(
  input: EnrollRepositoryInput,
  deps: EnrollmentDeps = {},
): EnrollmentResult {
  const ready = prepare(deps);
  if ('error' in ready) return { ok: false, error: ready.error };
  const repo = repositoryOf(input.source, input.value, deps);
  if ('error' in repo) return { ok: false, error: repo.error };
  const entry = enrollmentEntryOf({ kind: 'repo', key: repo.key, label: repo.label }, nowOf(deps));
  if (entry === undefined) {
    return {
      ok: false,
      error: 'Could not record that repository (its key was not valid), so nothing was enrolled.',
    };
  }
  const edit = editAttachmentScope(
    ready.base,
    ready.managed,
    ready.target.connection.endpoint,
    (raw) => {
      const { next, added } = addAttachmentScopeEntries(raw, ready.target.connection.endpoint, [
        entry,
      ]);
      return { next, changed: added };
    },
  );
  return finishEnroll(ready, edit, repo.key, true);
}

/**
 * What to ask before enrolling `key` when it is the account of a login signed in
 * now on a personal plan, or undefined when it is not.
 */
function personalPlanQuestion(
  ready: Ready,
  key: string,
  claude: ClaudeCodeLoginView | undefined,
  codex: CodexLoginView | undefined,
): string | undefined {
  if (claude?.key === key && claude.planState === 'other') {
    return (
      'The Claude Code login signed in now is on a personal plan, not a Team or Enterprise plan. ' +
      `Enrolling its organization sends the Claude Code sessions signed in to it to ${ready.name}, from any folder, ` +
      'and, where web chat capture is on, the replies in its claude.ai chats.'
    );
  }
  if (codex?.key === key && codex.planState === 'other') {
    return (
      'The Codex login signed in now is on a plan that is not a ChatGPT workspace plan. ' +
      `Enrolling its workspace sends every new Codex thread signed in to it to ${ready.name}, from any folder.`
    );
  }
  return undefined;
}

/** `aka enroll --account <key>` (with `--yes` as `confirmPersonal`), for the dashboard. */
export function enrollAccount(
  input: EnrollAccountInput,
  deps: EnrollmentDeps = {},
): EnrollmentResult {
  const ready = prepare(deps);
  if ('error' in ready) return { ok: false, error: ready.error };
  const typed = input.key.trim();
  if (typed.toLowerCase().startsWith(`${AGENT_KEY_PREFIX}:`)) {
    return {
      ok: false,
      error: 'An agent: key is never enrolled; enroll the account key it ends with.',
    };
  }
  const key = normalizeWebAccountKey(typed);
  const provider = key === undefined ? undefined : parseWebAccountKey(key)?.provider;
  if (key === undefined || provider === undefined) {
    return {
      ok: false,
      error: `${typed === '' ? 'That' : typed} is not an account key. An account key is claude:<organization-id> or chatgpt:<workspace-id>.`,
    };
  }
  const built = enrollmentEntryOf(
    { kind: 'account', key, label: ACCOUNT_ENTRY_LABELS[provider] },
    nowOf(deps),
  );
  if (built === undefined) {
    return {
      ok: false,
      error: 'Could not record that account (its key was not valid), so nothing was enrolled.',
    };
  }
  const entry: AttachmentScopeEntry = { ...built, codingAgents: true };
  const endpoint = ready.target.connection.endpoint;
  if (!holdsCodingAccount(ready.target.settings, endpoint, key) && !input.confirmPersonal) {
    const question = personalPlanQuestion(
      ready,
      key,
      provider === WEB_ACCOUNT_PROVIDER.Claude ? claudeCodeNow(ready) : undefined,
      provider === WEB_ACCOUNT_PROVIDER.ChatGpt ? codexNow(ready) : undefined,
    );
    if (question !== undefined) return { ok: false, confirm: question };
  }
  // Set by the updater when the account was stored for its chats only and gains
  // the coding-agent marker in place rather than being added.
  const marking = { inPlace: false };
  const edit = editAttachmentScope(ready.base, ready.managed, endpoint, (raw) => {
    const { next, added } = addAttachmentScopeEntries(raw, endpoint, [entry]);
    if (added.length > 0) return { next, changed: added };
    const marked = markCodingAgentEntries(next, endpoint, [key]);
    marking.inPlace = marked.marked.length > 0;
    return { next: marked.next, changed: marked.marked };
  });
  // A ChatGPT workspace has no earlier captures to queue: its web chat carries no key.
  const claude = provider === WEB_ACCOUNT_PROVIDER.Claude;
  return finishEnroll(ready, edit, key, claude && !marking.inPlace, claude && marking.inPlace);
}

/** `aka unenroll --repo <key>` / `aka unenroll --account <key>`, for the dashboard. */
export function unenroll(input: UnenrollInput, deps: EnrollmentDeps = {}): EnrollmentResult {
  const ready = prepare(deps);
  if ('error' in ready) return { ok: false, error: ready.error };
  const typed = input.key.trim();
  if (typed === '') return { ok: false, error: 'Nothing was named to unenroll.' };
  let matches: readonly string[];
  if (input.kind === 'account') {
    const key = normalizeWebAccountKey(typed);
    matches = key === undefined || key === typed ? [typed] : [typed, key];
    const learned = workSubscriptionsOn(ready.target.settings.attachmentScope)
      ? (heldIdentityOf(ready)?.workAccounts.map((account) => account.identity) ?? [])
      : [];
    const byHand =
      parseAttachmentScope(ready.target.settings.attachmentScope)?.entries.some((entry) =>
        matches.includes(entry.identity),
      ) ?? false;
    if (matches.some((match) => learned.includes(match)) && !byHand) {
      return {
        ok: false,
        error:
          'That account was validated automatically as a work subscription. Turn off work-subscription recognition to stop it.',
      };
    }
  } else {
    const canonical = canonicalRepoUrl(typed);
    matches = canonical === undefined || canonical === typed ? [typed] : [typed, canonical];
  }
  const endpoint = ready.target.connection.endpoint;
  const edit = editAttachmentScope(ready.base, ready.managed, endpoint, (raw) => {
    const { next, removed } = removeAttachmentScopeEntries(raw, endpoint, matches);
    return { next, changed: removed };
  });
  if (edit.kind !== 'saved') {
    return { ok: false, error: EDIT_ERRORS[edit.kind] };
  }
  if (edit.changed.length === 0) {
    return { ok: true, message: `${typed} is not enrolled with ${ready.name}; nothing changed.` };
  }
  return {
    ok: true,
    message:
      input.kind === 'repo'
        ? `Unenrolled ${edit.changed.join(', ')}. Sessions and scans you start from now on keep its activity on this machine, except sessions signed in to a recognised work subscription or an enrolled account.`
        : `Unenrolled ${edit.changed.join(', ')}. Sessions signed in to it stop forwarding at their next event; what is already recorded stays on this machine.`,
  };
}

/** `aka enroll --work-subscriptions` / `aka unenroll --work-subscriptions`, for the dashboard. */
export function setWorkSubscriptions(on: boolean, deps: EnrollmentDeps = {}): EnrollmentResult {
  const ready = prepare(deps);
  if ('error' in ready) return { ok: false, error: ready.error };
  if (ready.target.governed !== null) {
    return {
      ok: false,
      error:
        'Work subscriptions on this device cannot be changed while an administrator manages its connection. Nothing was changed.',
    };
  }
  const endpoint = ready.target.connection.endpoint;
  const edit = editAttachmentScope(ready.base, ready.managed, endpoint, (raw) => {
    const { next, changed } = on
      ? turnWorkSubscriptionsOn(raw, endpoint)
      : turnWorkSubscriptionsOff(raw, endpoint);
    return { next, changed: changed ? ['workSubscriptions'] : [] };
  });
  if (edit.kind !== 'saved') {
    return { ok: false, error: EDIT_ERRORS[edit.kind] };
  }
  if (on) {
    return {
      ok: true,
      message:
        edit.changed.length === 0
          ? 'Work subscriptions are already recognised on this device; nothing changed.'
          : `Work subscriptions are recognised again on this device for ${ready.name}.`,
    };
  }
  // Every time, so a forget that failed once is retried by the next.
  const learned = heldIdentityOf(ready)?.workAccounts.length ?? 0;
  const cleared = forgetWorkAccounts(dataDirOf(ready.base), {
    endpoint,
    credential: ready.target.credential,
  });
  const busy =
    learned > 0 && !cleared
      ? ' The work accounts this device had learned could not be cleared now because the record is busy; turning recognition off again clears them.'
      : '';
  return {
    ok: true,
    message:
      (edit.changed.length === 0
        ? 'Work-subscription recognition is already off on this device; nothing changed.'
        : `Stopped recognising work subscriptions for ${ready.name}. What you enrolled still forwards.`) +
      busy,
  };
}
