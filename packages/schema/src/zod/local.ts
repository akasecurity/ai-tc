// Local-mode contracts: the plugin-owned ~/.aka settings + machine-local
// identity, plus pure row mappers from the wire shapes (IngestEvent /
// DetectedFinding) to the SQLite `events`/`findings` tables, and from the same
// wire shapes onto the generalized audit/inspection tables the live capture
// path (recordCapture) writes today.
//
// No I/O and NO @akasecurity/detections dependency: masking of a raw match happens in
// the SDK *before* a DetectedFinding is built, so these mappers only reshape.
import * as z from 'zod';

import type {
  auditEvents,
  classifiedData,
  events,
  exceptions,
  findings,
  inspectionDefinitions,
  inspectionFindings,
  inventory,
  sourceProject,
} from '../drizzle/local/sqlite.ts';
import { isoToEpochMillis } from '../time.ts';
import type { AttachmentMode } from './control-plane.ts';
import { PluginWhoami, printable } from './control-plane.ts';
import type { IngestEvent } from './event.ts';
import type { ActionTaken, DetectedFinding, FindingLocation } from './finding.ts';
import { MAX_VARIABLE_NAME_LENGTH } from './finding.ts';
import type {
  AuditEventInput,
  CaptureAttributes,
  ClassifiedDataInput,
  InspectionDefinitionInput,
  InspectionFindingInput,
  InventoryInput,
  SourceProjectInput,
} from './meta.ts';
import { type BuiltinPolicyId, RedactFallback } from './policy.ts';
import type { Rule } from './rule.ts';
import { SightingShareConsent } from './sighting-share.ts';
import { VaultConsent, VaultInlineReveal, VaultKeyCustody } from './vault.ts';
import { isWebAccountKey } from './web-account.ts';

// A changelog marker for the WorkspaceSettings shape, not a migration trigger:
// v2 added historicalAccess; v3 added dataSharesInPlace; v4 added
// modelJudgeConsent; v5 added the secret-vault fields (vaultConsent,
// vaultKeyCustody, vaultInlineReveal); v6 added historySyncConsent; v7 added
// redactFallback; v8 added bodyRetention and webChatCapture; v9 added
// attachmentScope; v10 added sightingShareConsent; v11 added protectedPaths; v12 added coworkImport.
// Nothing reads it, and nothing re-stamps it — the
// `.default()` below only fills when the key is absent, and applyOnboarding's
// merge preserves whatever an existing settings.json already carries. So an
// already-onboarded machine keeps the version that first wrote its file,
// however often this is bumped. Every field added so far has been
// optional/defaulted (backward compatible), which is why no migration has been
// needed. Re-stamp this on write before relying on it to gate one.
export const WORKSPACE_SETTINGS_SPEC_VERSION = 12;

// The payload-shape version the /aka:setup model-judge sends to the model API.
// Recorded alongside a user's modelJudgeConsent so a consent granted against an
// older payload shape stops counting once this is bumped.
export const MODEL_JUDGE_PAYLOAD_VERSION = 1;

// The shape of the activity a machine sends to the deployment it is attached to
// on the DEFERRED path — the outbox. Recorded alongside a user's
// historySyncConsent so a grant given against a narrower payload stops counting
// once this is bumped: widening what is sent re-asks rather than assuming.
//
// v1 covered one lane: the activity already recorded BEFORE the machine
// attached, structural rows only, with `content` dropped by construction
// (rebuildAuditEvent) so no prompt or reply text could ride it.
//
// v2 WIDENS THE SUBJECT from "the pre-attach backlog" to "everything this
// machine still owes the deployment", which now includes CAPTURE rows whose
// `content` is the prompt / reply / tool-output text, masked only at detected
// spans. That is a genuinely different payload — it is the first version under
// which declining changes what text can leave the machine — so every v1 grant
// is invalidated and re-asked. The name is narrower than the meaning: the
// persisted key stays `historySyncConsent` because renaming an on-disk field
// would be this file's first settings migration, and the widened scope is
// carried by these comments and the copy rather than by a rename.
//
// What declining costs is bounded and is NOT a regression: the live forward is
// authorized by attaching and is unaffected. Declining only means an
// undelivered capture is DROPPED rather than retained and retried — exactly the
// behaviour of every release before the outbox existed.
//
// v3 WIDENS THE SUBJECT AGAIN, inside the same "everything this machine still
// owes" scope v2 opened — not a third lane, but the CAPTURE lane reaching
// further back. Through v2, a capture recorded before this machine ever
// attached could never be marked owed at all: `outbox_owed` was set only by a
// live forward that ran while attached, and a pre-attach capture never passed
// through that path. v3 adds ONE other writer of that marker —
// `markCaptureBacklogOwed`, called once from `aka attach` at the instant a
// human grants this consent, bounded to what is already on disk at that
// moment. So as of v3 the pre-attach backlog is no longer structural-only: it
// is marked owed and drains through the exact same capture lane, with the
// same masking rule, as a capture the live path failed to deliver. Every v2
// grant is invalidated and re-asked, for the same reason v1's was — declining
// now changes what text can leave the machine for a set of rows it did not
// before.
//
// Captures the live path itself marked owed are not under this grant: they are
// delivery of activity the attachment already permits, sent later by the same
// drain whether or not the grant is given. The grant covers the consent and
// enroll seeds, which mark history the live path never offered.
//
// v4 ADDS A SUBJECT the earlier grants never named: the labels a person gives
// on this machine — the exceptions they grant and the findings they dismiss,
// each with the reason picked from the fixed list (`label-report.ts`). Labels
// only: the reason a person TYPES never leaves, nor the local account name.
// Every v3 grant is invalidated and re-asked, because what the grant permits
// to leave the machine is wider than what it said when it was given.
export const HISTORY_SYNC_PAYLOAD_VERSION = 4;

// How the plugin runs.
//   'standalone' — everything against the local store under ~/.aka. No other
//     party participates, and this is the default and the only mode this
//     repository can complete on its own.
//   'attached'   — the machine is registered against an organization's own
//     deployment, which supplies policy and receives activity.
//
// THE TRANSPORT FOR 'attached' IS NOT IN THIS FILE, and the rule that keeps it
// out is narrower than it once was. This block used to say the transport was not
// in this TREE at all; @akasecurity/remote ended that — it is the one package
// here that reaches a network, and it reaches only the deployment a machine's
// own settings name.
//
// What lives here is still the STATE alone: the mode, the descriptor below, and
// nothing that parses, resolves or dials it. A machine set to 'attached' whose
// credential is missing or unusable behaves exactly as standalone; it never
// silently degrades detection.
export const RunMode = z.enum(['standalone', 'attached']);
export type RunMode = z.infer<typeof RunMode>;

// Which deployment this machine is attached to. Opaque to THIS FILE — nothing
// here parses, resolves or dials `endpoint`; it is stored so the dashboard can
// name what the user is attached to and so a detach has something to clear.
//
// "This file", not "this tree", for the same reason the RunMode block above was
// narrowed: @akasecurity/remote dials this endpoint, and the CLI and the local
// dashboard both ask it to. The block above was corrected when that landed and
// this one was not, which left the two neighbours disagreeing about the same
// fact — the weaker claim is the true one, and it is the only one this file can
// actually keep.
//
// DELIBERATELY CARRIES NO CREDENTIAL. A bearer token in settings.json would sit
// in a file every local process can read for as long as the attachment lasts,
// and this repository has no consumer for one. Whatever authenticates the
// attachment belongs to the distribution that owns the transport, in whatever
// store that distribution already uses for secrets.
export const ControlPlaneConnection = z
  .object({
    endpoint: z.string().min(1),
    // Display name for the deployment, shown instead of the raw endpoint.
    label: z.string().min(1).optional(),
    attachedAt: z.iso.datetime(),
  })
  .meta({ id: 'ControlPlaneConnection' });
export type ControlPlaneConnection = z.infer<typeof ControlPlaneConnection>;

// What happens to detected sensitive data (the onboarding "handling" choice).
// The single-action precursor to the structured Policy/PolicyBundle that grouped
// detection policies will use.
export const SimpleDetectionPolicy = z.enum(['redact', 'warn']);
export type SimpleDetectionPolicy = z.infer<typeof SimpleDetectionPolicy>;

// What AKA may review beyond the live session (the onboarding "historical &
// memory access" choice). 'full' consents to scanning pre-install surfaces —
// scratch/temp files, agent memory and prior conversation transcripts — for
// already-leaked secrets; 'session-only' declines, limiting AKA to what the
// current session, working tree, git history and pointed scans already cover.
// Default is 'session-only': historical scanning needs explicit opt-in, never
// an assumed grant on an upgrade.
export const HistoricalAccess = z.enum(['full', 'session-only']);
export type HistoricalAccess = z.infer<typeof HistoricalAccess>;

// A recorded model-judge consent: when it was given, and the payload shape it
// was given against. Named here (rather than inlined on WorkspaceSettings) so
// the plugin, CLI and dashboard all reference one shape.
export const ModelJudgeConsent = z.object({
  acknowledgedAt: z.iso.datetime(),
  payloadVersion: z.number().int().positive(),
});
export type ModelJudgeConsent = z.infer<typeof ModelJudgeConsent>;

// The single definition of "the user has consented to the CURRENT payload" —
// shared by the plugin's judge gate, the CLI and the dashboard so they cannot
// disagree about what counts as granted. Presence alone is not enough: a consent
// recorded against an older payload shape is stale, and stale reads as revoked
// (the user is asked again rather than silently held to a grant for a payload
// they never saw). Pure logic over the schema — no I/O — so every surface,
// including the bundler-agnostic dashboard views, can import it.
export function isModelJudgeConsentValid(consent: ModelJudgeConsent | undefined): boolean {
  return consent?.payloadVersion === MODEL_JUDGE_PAYLOAD_VERSION;
}

// A recorded consent to send, on the deferred path, the activity this machine
// still owes its deployment — the pre-attach backlog and, since payload v2, the
// captures no live forward delivered. Carries the payload shape it was given
// against and the deployment it was given for. The endpoint is part of the grant
// because consent to send to one deployment is never consent to send to another.
export const HistorySyncConsent = z.object({
  acknowledgedAt: z.iso.datetime(),
  payloadVersion: z.number().int().positive(),
  endpoint: z.string(),
});
export type HistorySyncConsent = z.infer<typeof HistorySyncConsent>;

// The single definition of "this machine may send what it owes to the deployment
// it is attached to now". Both halves must hold: a grant recorded against an
// older payload shape no longer covers what would be sent, and a grant given for
// a different deployment never travels. Either way stale reads as revoked, so
// the user is asked again rather than held to a grant they did not give. Pure
// logic over the schema — no I/O.
export function isHistorySyncConsentValid(
  consent: HistorySyncConsent | undefined,
  endpoint: string | undefined,
): boolean {
  if (consent === undefined || endpoint === undefined) return false;
  return consent.payloadVersion === HISTORY_SYNC_PAYLOAD_VERSION && consent.endpoint === endpoint;
}

/**
 * "This grant is for THIS deployment but was recorded against an older payload."
 *
 * Deliberately NOT the negation of isHistorySyncConsentValid, and the difference
 * is a safety property rather than a nicety. That predicate fails for two
 * unrelated reasons, and only one of them may be healed by re-saving:
 *
 *   old version, same endpoint  → stale. The user already chose to share with
 *                                 THIS deployment; what changed is what sharing
 *                                 means. Re-asking in place is honest.
 *   different endpoint          → NOT stale, whatever the version says. The
 *                                 grant names another deployment, and a surface
 *                                 that treated it as stale would offer to "re-
 *                                 consent" a machine into sending its activity
 *                                 somewhere the user never agreed to. It must
 *                                 read as no grant at all.
 *
 * So the endpoint clause is an equality here, not an omission: a caller asking
 * "should I offer a one-save re-consent?" must get `false` the moment the
 * deployment differs. Pure logic over the schema — no I/O.
 */
/** The payload version at which the pre-attach backlog's captured text joined the grant. */
export const HISTORY_SYNC_BACKLOG_TEXT_VERSION = 3;
/** The payload version at which the labels a person gives joined the grant (machine-wide only). */
export const HISTORY_SYNC_LABELS_VERSION = 4;

/**
 * What a grant recorded at `grantedAt` did not cover and the current version
 * does, for a stale grant: one list every surface words its re-ask from, so the
 * CLI, `aka status` and the dashboard cannot disagree. `newer` is a grant a
 * newer release recorded (a downgrade), which this release cannot vouch for.
 * Labels are sent from a machine-wide attachment only, so a personal device is
 * never told about them.
 */
export type HistorySyncChange = 'backlog-text' | 'labels' | 'newer';

export function historySyncChangesSince(
  grantedAt: number,
  mode: 'machine' | 'scoped',
): HistorySyncChange[] {
  if (grantedAt > HISTORY_SYNC_PAYLOAD_VERSION) return ['newer'];
  const changes: HistorySyncChange[] = [];
  if (grantedAt < HISTORY_SYNC_BACKLOG_TEXT_VERSION) changes.push('backlog-text');
  if (mode === 'machine' && grantedAt < HISTORY_SYNC_LABELS_VERSION) changes.push('labels');
  return changes;
}

export function isHistorySyncConsentStale(
  consent: HistorySyncConsent | undefined,
  endpoint: string | undefined,
): boolean {
  if (consent === undefined || endpoint === undefined) return false;
  return consent.endpoint === endpoint && consent.payloadVersion !== HISTORY_SYNC_PAYLOAD_VERSION;
}

/**
 * The longest `identity` a scope entry may hold, in the UTF-16 units `printable`
 * counts.
 *
 * Exported so the scope key a repository produces is held to the same length:
 * `canonicalRepoUrl` refuses a key longer than this, so every key it returns is
 * one an entry could carry. A second copy of the number would let the two drift
 * until a key was handed on that no user could enroll.
 *
 * A plain number: it registers nothing, and so carries no `.meta({ id })`.
 */
export const ATTACHMENT_SCOPE_IDENTITY_MAX_LENGTH = 512;

/**
 * One enrolled identity on a SCOPED attachment.
 *
 *   `repo`    — a canonical repository key, `host/owner/repo`: scheme,
 *               userinfo, port and `.git` dropped, host lowercased, path case
 *               kept, so one repository cloned over SSH or HTTPS has one key.
 *   `account` — a web-chat workspace identity, `<provider>:<workspace-id>`.
 *
 * `codingAgents: true` on an `account` entry says the user enrolled the account
 * for coding-agent sessions signed in to it as well as for its web chats.
 * Absent, the entry covers web chats only, which is how every entry written
 * before the marker reads. Any other value fails the entry.
 *
 * `identity` and `label` refuse control and format characters (`printable`, the
 * rule the whoami fields follow), because both are echoed to a terminal.
 * `identity` must also be non-empty: an event with no identity carries no key,
 * and an empty one must never match it.
 *
 * NOT STRICT. An unknown key, a provenance marker say, is stripped rather than
 * refused, so an entry written by a newer build still reads here. An unknown
 * `kind` fails the entry, and parseAttachmentScope drops that entry alone.
 *
 * NO `.meta({ id })`: this is on-disk settings, under WorkspaceSettings' rule.
 */
export const AttachmentScopeEntry = z.object({
  kind: z.enum(['repo', 'account']),
  identity: printable(ATTACHMENT_SCOPE_IDENTITY_MAX_LENGTH).min(1),
  label: printable(80).optional(),
  enrolledAt: z.iso.datetime(),
  codingAgents: z.literal(true).optional(),
});
export type AttachmentScopeEntry = z.infer<typeof AttachmentScopeEntry>;

/**
 * The identities a SCOPED attachment forwards, the deployment they were
 * enrolled for, and, optionally, the organization and account the record
 * belongs to.
 *
 * Bound by VALUE, HistorySyncConsent's rule: the record names its endpoint, and
 * a record for any other endpoint does not count (isAttachmentScopeValid).
 * Enrolling a repository with one deployment is not enrolling it with another,
 * and that holds without any writer having to remember to clear the record.
 *
 * `tenantName` and `userEmail` say WHO the record was built for: the
 * organization and account a whoami answer names, held to the bounds whoami
 * answers with (the same schemas, not copies). Every organization on a shared
 * deployment has the same endpoint, so the endpoint alone cannot tell one
 * tenant's record from another's. Both are optional: a record written without
 * them carries neither. A well-formed binding takes NO part in the forwarding
 * verdict: resolveScope and scopeVerdict never compare it with anything, so a
 * record with no binding forwards its entries exactly as one with a binding
 * does. The binding's values affect the verdict in one way only, set out below:
 * a value that is not valid makes the record read as no scope at all.
 * isAttachmentScopeBoundTo is what compares the binding with an organization
 * and account.
 *
 * `workSubscriptions` is the user's opt-out of work-subscription recognition on
 * this device: absent means on, and `'off'` means off. Any other value present
 * also reads as `'off'` and does not fail the envelope, so a value this build
 * does not know sends less and every enrolled entry keeps forwarding. Read it
 * through workSubscriptionsOn, which takes the stored value raw.
 *
 * NOT STRICT, so a field added to the envelope later is stripped by this reader
 * rather than failing it. A binding field that is present must be valid,
 * though: one that is not a printable string fails the envelope, the way a bad
 * endpoint does, and the record reads as no scope at all. NO `.meta({ id })`.
 *
 * Stored as `WorkspaceSettings.attachmentScope`, but NOT typed there: see that
 * field's note. Read a stored value through parseAttachmentScope.
 */
export const AttachmentScope = z.object({
  endpoint: z.string().min(1),
  tenantName: PluginWhoami.shape.tenantName.optional(),
  userEmail: PluginWhoami.shape.userEmail.optional(),
  workSubscriptions: z.literal('off').optional().catch('off'),
  entries: z.array(AttachmentScopeEntry),
});
export type AttachmentScope = z.infer<typeof AttachmentScope>;

// The envelope with its entries left unread, so one bad entry cannot fail the
// whole record. Module-private: callers get back an AttachmentScope.
const AttachmentScopeEnvelope = AttachmentScope.extend({ entries: z.array(z.unknown()) });

/**
 * A stored `attachmentScope`, validated where it is used.
 *
 * The envelope first: anything that is not an object with a non-empty string
 * `endpoint` and an array `entries`, or whose binding fields are present but not
 * printable strings, is no scope at all, `undefined`. Then each entry on its
 * own, keeping the valid ones, so an unknown `kind`, a control character or a
 * bad timestamp costs that entry and nothing else. Unknown keys are stripped
 * from both levels. The binding is kept when the record carries it, and no
 * binding key is added when it does not; the same holds for `workSubscriptions`.
 *
 * Never throws: a value that throws while it is read is no scope. Pure; no I/O.
 */
export function parseAttachmentScope(raw: unknown): AttachmentScope | undefined {
  try {
    const envelope = AttachmentScopeEnvelope.safeParse(raw);
    if (!envelope.success) return undefined;
    const entries: AttachmentScopeEntry[] = [];
    for (const candidate of envelope.data.entries) {
      const entry = AttachmentScopeEntry.safeParse(candidate);
      if (entry.success) entries.push(entry.data);
    }
    const { endpoint, tenantName, userEmail, workSubscriptions } = envelope.data;
    return {
      endpoint,
      ...(tenantName === undefined ? {} : { tenantName }),
      ...(userEmail === undefined ? {} : { userEmail }),
      ...(workSubscriptions === undefined ? {} : { workSubscriptions }),
      entries,
    };
  } catch {
    return undefined;
  }
}

// The stored scope when it counts for `endpoint`, else undefined. The one
// definition isAttachmentScopeValid and resolveScope share.
function scopeForEndpoint(raw: unknown, endpoint: string | undefined): AttachmentScope | undefined {
  if (endpoint === undefined) return undefined;
  const scope = parseAttachmentScope(raw);
  return scope?.endpoint === endpoint ? scope : undefined;
}

/**
 * Whether a stored scope counts for the deployment this machine is attached to
 * now: it parses (parseAttachmentScope) and names exactly that endpoint.
 *
 * Exact string equality, the comparison the credential's own endpoint binding
 * makes, so an endpoint spelled differently on re-attach reads as a different
 * deployment: the direction that forwards less. A valid record may hold no
 * entries. Pure; no I/O; never throws.
 */
export function isAttachmentScopeValid(raw: unknown, endpoint: string | undefined): boolean {
  return scopeForEndpoint(raw, endpoint) !== undefined;
}

/**
 * Whether a stored scope belongs to the deployment `endpoint` and to the
 * organization and account `who` names: it counts for `endpoint` (the rule
 * isAttachmentScopeValid applies) and carries both binding fields, each
 * non-empty and equal to `who`'s, byte for byte.
 *
 * Every organization on a shared deployment has the same endpoint, so a record
 * that merely names the endpoint may be another tenant's, or another account's
 * on the same machine. A record with no binding cannot be checked, so it answers
 * false: it might be someone else's. An empty field on either side binds
 * nothing and answers false too. A renamed organization reads as someone else,
 * so a record bound to the old name answers false. So does any record that is
 * unbound, mismatched, for another endpoint, or whose envelope fails to parse:
 * only an exact match answers true. A record that parses but holds an invalid
 * entry is read without that entry, and still answers true when its binding
 * matches.
 *
 * Only the two binding fields of `who` are read, so a full whoami answer may be
 * passed. NOT part of the forwarding verdict: scopeVerdict and resolveScope
 * never compare a well-formed binding with anything, so a record that counts for
 * the endpoint forwards its entries whatever this answers. Pure; no I/O; never
 * throws.
 */
export function isAttachmentScopeBoundTo(
  raw: unknown,
  endpoint: string,
  who: Pick<PluginWhoami, 'tenantName' | 'userEmail'>,
): boolean {
  try {
    const scope = scopeForEndpoint(raw, endpoint);
    if (scope === undefined) return false;
    const { tenantName, userEmail } = scope;
    if (tenantName === undefined || userEmail === undefined) return false;
    if (tenantName === '' || userEmail === '') return false;
    return tenantName === who.tenantName && userEmail === who.userEmail;
  } catch {
    return false;
  }
}

/** The version of the attached-identity record this build writes and reads. */
export const ATTACHED_IDENTITY_SPEC_VERSION = 1;

/** The most work accounts an attached-identity record holds. */
export const ATTACHED_IDENTITY_WORK_ACCOUNTS_MAX = 8;

// A sha256 digest, and its first 64 bits, as lower-case hex.
const DIGEST_HEX = /^[0-9a-f]{64}$/;
const SHORT_DIGEST_HEX = /^[0-9a-f]{16}$/;

/**
 * Who attached this machine, kept beside the credential it belongs to as digests
 * only: the deployment, a digest of the credential, a digest of the attached
 * user's email, the tag that user's agent keys carry, where the record came from
 * (the attach, or a later whoami), when, and the work accounts validated on this
 * machine since, each an `account` entry (isLearnedWorkAccount).
 *
 * It holds no email, organization name or key. Read a stored one through
 * parseAttachedIdentity, and ask attachedIdentityHolds whether it counts.
 *
 * NOT STRICT, and NO `.meta({ id })`: it is on-disk state, under
 * WorkspaceSettings' rule.
 */
export const AttachedIdentity = z.object({
  specVersion: z.literal(ATTACHED_IDENTITY_SPEC_VERSION),
  endpoint: z.string().min(1),
  credentialDigest: z.string().regex(DIGEST_HEX),
  attachedUserDigest: z.string().regex(DIGEST_HEX),
  scopeTag: z.string().regex(SHORT_DIGEST_HEX),
  source: z.enum(['attach', 'whoami']),
  checkedAt: z.iso.datetime(),
  workAccounts: z.array(AttachmentScopeEntry).max(ATTACHED_IDENTITY_WORK_ACCOUNTS_MAX),
});
export type AttachedIdentity = z.infer<typeof AttachedIdentity>;

// The record with its work accounts left unread, so one bad entry cannot fail
// the whole record.
const AttachedIdentityEnvelope = AttachedIdentity.extend({ workAccounts: z.array(z.unknown()) });

/** Whether an entry is a learned work account: an `account` entry whose identity is a web account key. */
export function isLearnedWorkAccount(entry: AttachmentScopeEntry): boolean {
  return entry.kind === 'account' && isWebAccountKey(entry.identity);
}

/**
 * A stored attached-identity record, validated, or `undefined`.
 *
 * The envelope first: anything that is not a record of this version with every
 * identity field well formed is no record. Then each work account on its own:
 * an entry that is not a learned work account is dropped and the rest are kept
 * in stored order, at most ATTACHED_IDENTITY_WORK_ACCOUNTS_MAX of them. Unknown
 * keys are stripped. Never throws.
 */
export function parseAttachedIdentity(raw: unknown): AttachedIdentity | undefined {
  try {
    const envelope = AttachedIdentityEnvelope.safeParse(raw);
    if (!envelope.success) return undefined;
    const workAccounts: AttachmentScopeEntry[] = [];
    for (const candidate of envelope.data.workAccounts) {
      if (workAccounts.length === ATTACHED_IDENTITY_WORK_ACCOUNTS_MAX) break;
      const entry = AttachmentScopeEntry.safeParse(candidate);
      if (entry.success && isLearnedWorkAccount(entry.data)) workAccounts.push(entry.data);
    }
    return { ...envelope.data, workAccounts };
  } catch {
    return undefined;
  }
}

/** What an attached-identity record has to match to count (attachedIdentityHolds). */
export interface AttachedIdentityBinding {
  /** The endpoint in force, `settings.controlPlane.endpoint`. */
  readonly endpoint: string | undefined;
  /** The digest of the key the credential holds. */
  readonly credentialDigest: string | undefined;
  /** The credential's attachment mode. */
  readonly mode: AttachmentMode | undefined;
}

/**
 * Whether a stored attached-identity record counts: the attachment is exactly
 * `'scoped'`, the record parses, and it names this endpoint and this
 * credential's digest, each compared exactly. Otherwise this machine has no
 * attached user, no learned work account and no agent key. Pure; never throws.
 */
export function attachedIdentityHolds(record: unknown, binding: AttachedIdentityBinding): boolean {
  try {
    if (binding.mode !== 'scoped') return false;
    if (binding.endpoint === undefined || binding.credentialDigest === undefined) return false;
    const parsed = parseAttachedIdentity(record);
    return (
      parsed?.endpoint === binding.endpoint && parsed.credentialDigest === binding.credentialDigest
    );
  } catch {
    return false;
  }
}

// When an observation was made, in epoch milliseconds.
const OBSERVED_AT = z.number().int().nonnegative();
// The binding hash of the attachment an observation was made under.
const BINDING_HASH = z.string().regex(SHORT_DIGEST_HEX);
// A work account's hash. Written only for a work account, never for a personal one.
const ACCOUNT_HASH = z.string().regex(DIGEST_HEX);
// A login file's fingerprint, as one string.
const LOGIN_FILE_FINGERPRINT = z.string().min(1).max(256);

/**
 * One line of a session's account log: an append-only record of what each hook
 * saw of the login a coding agent's session runs under.
 *
 *   `k`     — a login view: `w` a work login, with its account's hash `h`;
 *             `n` not one; `v` a veto; `u` unreadable.
 *   `b`     — a session boundary.
 *   `inh`   — a resumed session inherits its account.
 *   `start` — a Codex thread's start: its account's hash, `none`, or `pending`
 *             while the thread's head is not yet on disk, and the login file's
 *             fingerprint `fp`. A resume is always `none`, with no `fp`.
 *   `s`     — on its own, a Codex baseline (the login file changed and still held
 *             for the thread's account, `fp` beside it) or the thread's sticky
 *             `none`.
 *
 * `t` is when, `bd` the binding hash of the attachment the line was written
 * under. A line carries an account hash only for a work account, never for a
 * personal one. NOT STRICT, so a key a newer build adds is stripped rather than
 * failing the line, except `start` on a baseline or a sticky none: those two
 * refuse it, so a start line this build cannot read is never taken for either.
 * NO `.meta({ id })`: on-disk state.
 */
export const SessionAccountObservation = z.union([
  z.object({
    t: OBSERVED_AT,
    bd: BINDING_HASH,
    start: z.enum(['startup', 'clear', 'fork']),
    s: z.union([ACCOUNT_HASH, z.literal('none'), z.literal('pending')]),
    fp: LOGIN_FILE_FINGERPRINT,
  }),
  z.object({ t: OBSERVED_AT, bd: BINDING_HASH, start: z.literal('resume'), s: z.literal('none') }),
  z.object({
    t: OBSERVED_AT,
    bd: BINDING_HASH,
    s: ACCOUNT_HASH,
    fp: LOGIN_FILE_FINGERPRINT,
    start: z.never().optional(),
  }),
  z.object({ t: OBSERVED_AT, bd: BINDING_HASH, s: z.literal('none'), start: z.never().optional() }),
  z.object({ t: OBSERVED_AT, bd: BINDING_HASH, k: z.literal('w'), h: ACCOUNT_HASH }),
  z.object({ t: OBSERVED_AT, bd: BINDING_HASH, k: z.enum(['n', 'v']) }),
  z.object({ t: OBSERVED_AT, k: z.literal('u') }),
  z.object({ t: OBSERVED_AT, b: z.enum(['startup', 'clear', 'resume']) }),
  z.object({ t: OBSERVED_AT, bd: BINDING_HASH, inh: z.literal(true) }),
]);
export type SessionAccountObservation = z.infer<typeof SessionAccountObservation>;

// The behavior the user consented to when they allowed the browser extension to
// write down what it observes on a web chat. A grant recorded against an older
// version stops counting, so widening what is recorded re-asks rather than
// riding a narrower grant — the same rule VAULT_CONSENT_VERSION carries.
//
// v1 covers, per assistant turn: the model, the token counts the site reported,
// the names of the tool calls the reply made with their salient argument masked,
// and the reply's own text under the stored `responses` mode — in which a
// detected value is masked only where the detection that flagged it resolves to
// redact or stronger, exactly as on every other capture path. Account and quota
// snapshots are NOT in it; the account data the extension records is covered by
// its own grant (WEB_CHAT_ACCOUNT_CONSENT_VERSION).
export const WEB_CHAT_CAPTURE_CONSENT_VERSION = 1;

// A recorded consent to that, carrying the version it was given against. Same
// two fields as VaultConsent, and separate from it because the two authorize
// unrelated things: one is a custody change on what is redacted, this one is a
// new class of row being written at all.
export const WebChatCaptureConsent = z.object({
  acknowledgedAt: z.iso.datetime(),
  version: z.number().int().positive(),
});
export type WebChatCaptureConsent = z.infer<typeof WebChatCaptureConsent>;

// Which assistant replies are kept as `response` captures.
//
//   with-findings  only a reply a scan found something in (the default)
//   always         every reply, which is a full conversation corpus at rest
//   never          no reply text at all — the per-turn metadata still lands
//
// A vocabulary rather than a boolean because 'never' and an absent grant are
// different answers: 'never' keeps the model, token and tool metadata and drops
// the text, while no grant writes nothing new at all.
export const WebChatResponseCapture = z.enum(['with-findings', 'always', 'never']);
export type WebChatResponseCapture = z.infer<typeof WebChatResponseCapture>;

// The account data the user consented to the browser extension recording, with
// its own version so it re-asks on its own. Separate from
// WEB_CHAT_CAPTURE_CONSENT_VERSION because it authorizes a separate thing: a
// capture grant given for v1 stays valid when this one is added.
//
// v1 covers the detected-account record: for each web chat account a site's own
// requests named, its key (`claude:<organization-id>`), the site, and when it was
// first and last seen. No account name, email, plan, quota, conversation or text.
// It is written only on this machine, and the key is never sent to a deployment.
export const WEB_CHAT_ACCOUNT_CONSENT_VERSION = 1;

// What the browser extension may record from a web chat, and the grants that
// authorize it.
//
// `account` is the user's switch for account data, and `accountConsent` the
// grant behind it; both must agree (isWebChatAccountGrantValid). It defaults to
// false.
export const WebChatCapture = z.object({
  responses: WebChatResponseCapture.default('with-findings'),
  account: z.boolean().default(false),
  // Absent until granted. Presence alone does not authorize anything — see
  // isWebChatCaptureConsentValid.
  consent: WebChatCaptureConsent.optional(),
  // Absent until granted — see isWebChatAccountGrantValid. The same two fields as
  // `consent`, carrying WEB_CHAT_ACCOUNT_CONSENT_VERSION.
  accountConsent: WebChatCaptureConsent.optional(),
});
export type WebChatCapture = z.infer<typeof WebChatCapture>;

// The single definition of "the user has consented to what is recorded TODAY" —
// shared by the recording gate, the settings writer and the dashboard form so
// they cannot disagree about what counts as granted. Presence is not enough: a
// grant recorded against an older version is stale, and stale reads as revoked.
// Pure logic over the schema — no I/O — so every surface, including the
// bundler-agnostic dashboard views, can import it.
export function isWebChatCaptureConsentValid(consent: WebChatCaptureConsent | undefined): boolean {
  return consent?.version === WEB_CHAT_CAPTURE_CONSENT_VERSION;
}

// The one definition of "the user has agreed to account data being recorded
// TODAY": the switch is on AND the grant was given at the current version. Either
// alone authorizes nothing, so a switch left on beside a revoked or stale grant
// records nothing. Independent of the capture grant: neither implies the other.
// Pure logic over the schema, no I/O.
export function isWebChatAccountGrantValid(webChat: WebChatCapture | undefined): boolean {
  return (
    webChat?.account === true &&
    webChat.accountConsent?.version === WEB_CHAT_ACCOUNT_CONSENT_VERSION
  );
}

// Why a machine records less from a web chat than its consent says, or nothing.
// 'personal-device': it is attached with `aka attach --scoped`, where a web chat
// is in scope only in an account enrolled with `aka enroll --account`
// (isScopeKeyEnrolled), and a typed prompt never is. 'unreadable-attachment': it
// holds a control-plane credential this build cannot read, so what it was
// attached as is unknown, the answer is the one that records less, and nothing
// is recorded.
export const WebChatWithholding = z.enum(['personal-device', 'unreadable-attachment']);
export type WebChatWithholding = z.infer<typeof WebChatWithholding>;

// Onboarding answers + global prefs, persisted to ~/.aka/settings/settings.json.
// Versioned and default-filled so future config steps are additive: a
// settings.json written by an older plugin still parses, with any missing key
// taking its default.
//
// Plugin-local only — deliberately NO `.meta({ id })`. An id registers the shape
// in Zod's global registry, and a consumer walking that registry publishes every
// entry it finds under that name. This is on-disk plugin configuration, not a
// shape anything refers to by name, so it stays unregistered.
// How long a captured event's BODY is kept before this machine expires it.
//
// 30 days. Nothing decides this for the product — it is a default chosen against
// what a machine actually accumulates: on a real 6 GB store, `content` older
// than 90 days was 0 MB, older than 30 days 83 MB, and older than 7 days
// 4,967 MB of a 5,274 MB total. So a month keeps a full forensic window while
// still discarding the overwhelming bulk of what a store this shape grows.
export const BODY_RETENTION_DEFAULT_DAYS = 30;

// Expiring a body clears `content` and stamps `content_expired_at`. It does NOT
// delete the row: the event, its timestamps, severity, action_taken and repo,
// and every finding derived from it survive untouched, which is why
// `audit_events` stays an unbounded table rather than becoming a swept one.
//
// OFF by default, and that is deliberate rather than cautious. Every other field
// here that changes what this product keeps or discloses — historicalAccess,
// vaultConsent, modelJudgeConsent, historySyncConsent — defaults to the
// non-destructive stance and is an explicit opt-in. This is the same class of
// decision pointing the other way (destroying data rather than disclosing it),
// so it gets the same rule: never an assumed default on upgrade or fresh
// install.
//
// `enabled` and `retainDays` lock as ONE unit, the way runMode + controlPlane
// do. An administrator who mandates a retention window wants the day count
// enforced alongside the toggle, not a count the user can widen while the
// toggle stays pinned on.
export const BodyRetention = z
  .object({
    enabled: z.boolean().default(false),
    // Never 0, and the ceiling is a fat-finger guard rather than a policy
    // limit — `enabled` is the real gate. A low value cannot reach a row the
    // sync ledger still owes: the sweep's age filter only ever NARROWS a
    // candidate set that is already bounded by "delivered, or never owed".
    retainDays: z.number().int().min(1).max(3650).default(BODY_RETENTION_DEFAULT_DAYS),
  })
  .meta({ id: 'BodyRetention' });
export type BodyRetention = z.infer<typeof BodyRetention>;

// The most entries a protected-path list holds, and the longest one. Both are
// fat-finger and cost bounds rather than policy: the list is matched against
// every file path a tool call names, so its size is a per-call cost.
export const MAX_PROTECTED_PATH_ENTRIES = 256;
export const MAX_PROTECTED_PATH_ENTRY_CHARS = 1024;

// One entry of the protected-path list: an absolute folder or file (`/`, `~/`
// or a drive letter), or a glob. The dialect is defined where it is matched,
// in @akasecurity/plugin-sdk's protected-paths module; the contract here is
// only the shape and the bounds.
export const ProtectedPathEntry = z.string().trim().min(1).max(MAX_PROTECTED_PATH_ENTRY_CHARS);
export type ProtectedPathEntry = z.infer<typeof ProtectedPathEntry>;

// Each entry is judged on its own: one that is not a string, is blank, or is over
// the length bound is dropped, and the list is cut at the entry cap, so one bad
// entry never costs the others their protection.
export const ProtectedPaths = z.array(z.unknown()).transform((entries) =>
  entries
    .flatMap((entry) => {
      const parsed = ProtectedPathEntry.safeParse(entry);
      return parsed.success ? [parsed.data] : [];
    })
    .slice(0, MAX_PROTECTED_PATH_ENTRIES),
);
export type ProtectedPaths = z.infer<typeof ProtectedPaths>;

export const WorkspaceSettings = z.object({
  specVersion: z.number().int().positive().default(WORKSPACE_SETTINGS_SPEC_VERSION),
  runMode: RunMode.default('standalone'),
  // Present only while attached; a detach clears it. Its presence is what makes
  // `runMode: 'attached'` mean anything — see isAttached.
  controlPlane: ControlPlaneConnection.optional(),
  policy: SimpleDetectionPolicy.default('redact'),
  // Consent for scanning pre-install surfaces; opt-in (see HistoricalAccess).
  historicalAccess: HistoricalAccess.default('session-only'),
  // In-place egress extraction on the scan paths; disable to stop all Data
  // Shares writes.
  dataSharesInPlace: z.boolean().default(true),
  // Consent to keep a RECOVERABLE encrypted copy of detected values in the local
  // vault, instead of destroying them. Absent by default: this is a custody
  // change from one-way redaction, so it is never an assumed grant on upgrade.
  // Revoking stops future vaulting; it does not erase what is already stored —
  // purging the vault is the eraser.
  vaultConsent: VaultConsent.optional(),
  // Where the vault master key lives.
  vaultKeyCustody: VaultKeyCustody.default('file'),
  // How a pointer renders in assistant prose on screen (see VaultInlineReveal).
  vaultInlineReveal: VaultInlineReveal.default('masked'),
  // What a `redact` policy degrades to on a FIELD the host cannot rewrite in
  // place. Not a handling policy: the policy has already resolved to redact,
  // and this only says what happens when the host offers no channel to carry it
  // out — Antigravity's PreToolUse has no updatedInput at all, and Codex and
  // Claude Code decline to mask a field that EXECUTES because masking would
  // change what runs. Per FIELD rather than per host, so a host that can
  // rewrite some inputs keeps true redaction on those.
  //
  // Spelled in the built-in policy vocabulary rather than as a fresh enum, so
  // an attached machine's merge is `strongerAction` over the one action ladder
  // and no second rank order exists to drift from it. 'deny' is a host wire
  // word and stays out of the stored value.
  redactFallback: RedactFallback.default('warn'),
  // Absent until /aka:setup completes; its presence is what "onboarded" means.
  onboardedAt: z.iso.datetime().optional(),
  // Records that the user consented to sending findings to the model API for
  // the /aka:setup judge, along with the payload-shape version they agreed to.
  // Absent until granted; a stale payloadVersion means the consent no longer
  // covers the current payload and must be re-granted.
  modelJudgeConsent: ModelJudgeConsent.optional(),
  // Records that the user consented to the DEFERRED send — the outbox — along
  // with the payload shape and the endpoint they agreed to. Since payload v3
  // that covers the pre-attach backlog AND undelivered captures alike, and both
  // carry prompt/reply/tool-output text in `content`; the key name predates
  // both widenings. Absent until granted, and a grant for a different endpoint
  // or an older payload no longer counts.
  historySyncConsent: HistorySyncConsent.optional(),
  // Records that the user agreed to share credential sightings with the
  // deployment the grant names. Absent until granted; `aka detach` clears it.
  // Whether sharing is actually on is resolveSightingSharing's answer, which
  // also weighs the attachment mode, the endpoint and the managed settings.
  //
  // `.catch` reads a grant this schema cannot parse, such as one recorded
  // before grants named a deployment, as no grant. Without it the whole file
  // fails to parse and every setting falls back to its default.
  sightingShareConsent: SightingShareConsent.optional().catch(undefined),
  // The identities a SCOPED attachment forwards and the deployment they were
  // enrolled for (see AttachmentScope). Absent until something is enrolled.
  //
  // `z.unknown()`, NOT `AttachmentScope`, and the difference is this field's
  // whole failure mode. A settings.json that fails this schema reads as the
  // unonboarded defaults (readUserSettings in @akasecurity/persistence), and the
  // next save writes those defaults back over it. Typed, one entry with an
  // unknown `kind`, a control character or a bad timestamp would cost the
  // attachment, every consent and onboardedAt, permanently. Untyped, the value
  // is kept exactly as found and validated where it is used: parseAttachmentScope
  // drops a bad entry by itself, and on a scoped attachment resolveScope reads a
  // bad envelope as no entries, which keeps every event local.
  //
  // No default: absent must stay absent, so defaultWorkspaceSettings() and a
  // fresh settings.json do not change. No `.meta({ id })`, like every field
  // here. Not a ManagedSettingKey.
  attachmentScope: z.unknown().optional(),
  // What the browser extension may record from a web chat, and the grant that
  // authorizes it. Absent until the user answers: recording something that was
  // never recorded before is never an assumed grant on upgrade, so the whole
  // block is optional rather than defaulted in. What an absent block means is
  // webChatCaptureOf's answer, in one place.
  //
  // Enforcement is NOT gated on this. A machine that has never answered still
  // blocks, redacts and warns on what a user sends; the grant covers what is
  // written down.
  webChatCapture: WebChatCapture.optional(),
  // Local body expiry (see BodyRetention). Off until switched on; expiring a
  // body never removes the row or its findings.
  bodyRetention: BodyRetention.default({
    enabled: false,
    retainDays: BODY_RETENTION_DEFAULT_DAYS,
  }),
  // Folders and file name globs whose files a tool call may not touch
  // unflagged: a Read, Grep, Glob or Bash naming one becomes a finding under
  // the command-risk pack's policy. Absent means none are protected, and
  // protectedPathsOf is the one reader.
  //
  // A bad entry is dropped on its own (see ProtectedPaths); `.catch(undefined)`
  // reads a value that is not a list at all as no list. A settings.json that
  // fails this schema reads as the unonboarded defaults, and the next save
  // writes those back over it, so a malformed value must not cost every other
  // setting. Not a ManagedSettingKey.
  protectedPaths: ProtectedPaths.optional().catch(undefined),
  // Whether Claude Desktop Cowork sessions are imported into the local store.
  // On by default; 'off' stops the import. A value that is neither reads as
  // 'on' so it cannot fail the whole settings parse. Not a ManagedSettingKey.
  coworkImport: z.enum(['on', 'off']).default('on').catch('on'),
});
export type WorkspaceSettings = z.infer<typeof WorkspaceSettings>;

// The default (unonboarded) settings the SDK falls back to when no file exists.
export function defaultWorkspaceSettings(): WorkspaceSettings {
  return WorkspaceSettings.parse({});
}

/**
 * The web-chat capture block in force, whether or not the file carries one.
 *
 * One definition of what an unanswered machine does, so the settings writer, the
 * dashboard form and the recording gate cannot each invent their own. An absent
 * block resolves to the schema's own defaults — reply text only where a scan
 * found something, no account data — and to NO grant, so it authorizes nothing.
 */
export function webChatCaptureOf(settings: WorkspaceSettings): WebChatCapture {
  return settings.webChatCapture ?? WebChatCapture.parse({});
}

/** The protected-path list in force: empty when the file carries none. */
export function protectedPathsOf(settings: WorkspaceSettings): readonly ProtectedPathEntry[] {
  return settings.protectedPaths ?? [];
}

/**
 * Whether this machine is actually attached. The mode alone is not enough: a
 * settings file can carry `runMode: 'attached'` with no descriptor (an older
 * file, a hand edit, an interrupted attach), and treating that as attached
 * would show the user a connection that does not exist and offer them a detach
 * that clears nothing. Both halves, or standalone.
 */
export function isAttached(settings: WorkspaceSettings): boolean {
  return settings.runMode === 'attached' && settings.controlPlane !== undefined;
}

/** What a forward path does with one event: send it, or keep it on this machine. */
export type ScopeVerdict = 'forward' | 'local';

/**
 * The scope a forward path decides against: built once from a settings read by
 * resolveScope, then asked per event by scopeVerdict for the price of a Set
 * lookup. In `machine` mode `keys` is empty and never consulted.
 */
export interface ResolvedAttachmentScope {
  readonly mode: AttachmentMode;
  readonly keys: ReadonlySet<string>;
}

/**
 * Resolve an attachment's mode and stored scope into what scopeVerdict reads.
 *
 *   machine — everything forwards; the stored scope is not read at all.
 *   scoped  — the identities of the stored scope's valid entries, when the
 *             record counts for `endpoint` (isAttachmentScopeValid), plus
 *             `extraEntries`.
 *
 * `extraEntries` is how identities that never live in settings.json join the
 * set. They are merged here, in memory; `scope` is only read, so nothing passed
 * this way can reach a saved file. Each is validated exactly like a stored
 * entry, and they count whether or not the stored record does: the caller
 * vouches for them, so they are not checked against `endpoint`.
 *
 * Anything but an exact `'machine'` resolves as scoped. A throw anywhere — a
 * hostile input, an extra-entry list that cannot be iterated — resolves to
 * scoped with no keys, so everything stays local. Resolve again after every
 * settings read: a set kept across reads would keep forwarding a repository
 * after it was unenrolled. Pure; no I/O.
 */
export function resolveScope(
  input: { mode: AttachmentMode; scope: unknown; endpoint: string | undefined },
  extraEntries?: readonly AttachmentScopeEntry[],
): ResolvedAttachmentScope {
  try {
    if (input.mode === 'machine') return { mode: 'machine', keys: new Set() };
    const keys = new Set<string>();
    const stored = scopeForEndpoint(input.scope, input.endpoint);
    for (const entry of stored?.entries ?? []) {
      keys.add(entry.identity);
    }
    for (const candidate of extraEntries ?? []) {
      const entry = AttachmentScopeEntry.safeParse(candidate);
      if (entry.success) keys.add(entry.data.identity);
    }
    return { mode: 'scoped', keys };
  } catch {
    return { mode: 'scoped', keys: new Set() };
  }
}

/**
 * The one forwarding decision: send this event, or keep it local.
 *
 *   machine — 'forward', whatever the key.
 *   scoped  — 'forward' only for a non-empty key in the resolved set, compared
 *             byte-for-byte. No key, an empty key, a key out of scope, or a
 *             throw is 'local'.
 *
 * Fail-closed toward the deployment. It answers what to send, never whether to
 * capture. O(1): a Set lookup, with no I/O and no re-validation.
 */
export function scopeVerdict(
  resolved: ResolvedAttachmentScope,
  key: string | undefined,
): ScopeVerdict {
  try {
    if (resolved.mode === 'machine') return 'forward';
    if (typeof key !== 'string' || key === '') return 'local';
    return resolved.keys.has(key) ? 'forward' : 'local';
  } catch {
    return 'local';
  }
}

/**
 * Whether `key` is enrolled on this machine's scoped attachment: one of the
 * entries the stored scope record holds for the endpoint in force. A record for
 * another endpoint, or none, enrolls nothing; so does an empty or missing key.
 *
 * Says nothing about the mode: a machine-wide attachment forwards whatever is
 * enrolled, and a caller deciding what to SEND asks scopeVerdict instead. This
 * answers "did the user enroll it here", which is what the browser extension's
 * host decides an account's chats by on a personal device. Pure; never throws.
 */
export function isScopeKeyEnrolled(
  settings: Pick<WorkspaceSettings, 'controlPlane' | 'attachmentScope'>,
  key: string | undefined,
): boolean {
  try {
    const resolved = resolveScope({
      mode: 'scoped',
      scope: settings.attachmentScope,
      endpoint: settings.controlPlane?.endpoint,
    });
    return scopeVerdict(resolved, key) === 'forward';
  } catch {
    return false;
  }
}

/**
 * The scope as the filter value a store read takes: `undefined` in machine mode,
 * meaning no filter at all, else the resolved keys, sorted. An empty list is a
 * real answer and matches nothing.
 *
 * HOW A CALLER CONSUMES IT. A list is bound as ONE parameter, a JSON array, and
 * matched with `IN (SELECT value FROM json_each(:scopeKeys))`, where `[]` selects
 * no row. It is never interpolated into an `IN (…)` list: that puts values taken
 * from remote URLs someone else wrote into the SQL text. Nor is it spread into
 * one placeholder per key, which keeps the values out of the text but makes the
 * statement depend on how many keys there are, so it cannot be prepared once
 * beside the machine-mode statement. `undefined` is machine mode: run the
 * statement WITHOUT the filter. Test for `undefined` itself, never for
 * emptiness, because reading `[]` as "no filter" would turn the answer that
 * selects nothing into the one that selects everything.
 *
 * One function, so every read is handed the same value and the machine/scoped
 * choice is written once. A throw while reading the keys gives `[]`: a read that
 * cannot tell what is in scope selects nothing. Pure; no I/O.
 */
export function scopeFilterOf(resolved: ResolvedAttachmentScope): readonly string[] | undefined {
  try {
    if (resolved.mode === 'machine') return undefined;
    return [...resolved.keys].sort();
  } catch {
    return [];
  }
}

/**
 * Whether local body expiry may touch the SYNC LANE — the `prompt`, `response`
 * and `tool_use` bodies an attached machine forwards.
 *
 * A row on that lane is owed until `synced_at` is stamped, and "nothing is
 * claiming it right now" is not the same question: `aka sync-history --on`
 * claims the whole backlog retroactively, with no age bound at all. So this is
 * false whenever anything could still make those rows owed — attached, holding
 * half an attachment, or carrying a history-sync grant — and expiring them then
 * would drop data the organization is entitled to, silently and unrecoverably.
 *
 * `code_change` is outside this question entirely: it is structurally excluded
 * from the backlog drain, so no sync state makes one of those bodies owed.
 *
 * ONE predicate, because the CLI's manual pass and the background sweep must
 * never disagree about it — two copies would be two answers, and only one of
 * them would be the safe one.
 */
export function canSweepSyncLane(settings: WorkspaceSettings): boolean {
  return (
    settings.runMode !== 'attached' &&
    settings.controlPlane === undefined &&
    settings.historySyncConsent === undefined
  );
}

/**
 * What local body expiry may do to the SYNC LANE on this machine — the third
 * answer `canSweepSyncLane`'s yes-or-no cannot give once an attachment can be
 * scoped.
 *
 *   - `sweep`: nothing could make an unsynced sync-lane body owed, so it ages
 *     out like any other body;
 *   - `hold-all`: every unsynced sync-lane body could still be owed, so none is
 *     expired;
 *   - `hold-keys`: a scoped attachment owes the unsynced bodies stamped with
 *     one of `keys`, so those are held, and so is any unsent body still marked
 *     owed whatever its key (an earlier machine attachment's undelivered forward
 *     leaves that marker, and enrolling its repository later makes it
 *     reachable). Every other one ages out. A body with no key and no owed
 *     marker is in that group, because nothing can ever forward it from a scoped
 *     machine.
 */
export type SyncLaneRetention =
  | { readonly kind: 'sweep' }
  | { readonly kind: 'hold-all' }
  | { readonly kind: 'hold-keys'; readonly keys: readonly string[] };

/**
 * The sync lane's retention, from the settings in force and the scope the
 * credential's mode resolves to. `resolved` is undefined when the attachment's
 * credential could not be read.
 *
 * FAIL-CLOSED TOWARD HOLDING — the opposite direction from the forwarding
 * verdict, and that difference is why this is more than `scopeFilterOf`. An
 * empty key set is the safe answer for forwarding, send nothing, and the
 * destructive one here, hold nothing: the bodies of every enrolled repository
 * would expire, unrecoverably, since the drain skips for ever a body it can no
 * longer rebuild. `resolveScope` returns exactly that empty set when the scope
 * record is unreadable or when it throws, and `scopeFilterOf` returns `[]` when
 * the keys throw as they are read. So the record is checked here directly, the
 * keys are read here directly, and every input this cannot trust holds
 * everything:
 *
 *   - an attachment whose credential could not be read;
 *   - a machine attachment, which owes every unsynced body;
 *   - a scope record that is absent, not an object, or for another deployment —
 *     an older settings writer strips the record, and that must not read as
 *     'nothing enrolled';
 *   - a record that lost an entry to validation, whose bodies may still be owed
 *     once the record is repaired;
 *   - a resolved key set that misses an identity the record names, or that
 *     cannot be read;
 *   - any throw.
 *
 * Only a whole, valid record for this deployment earns `hold-keys`. An empty
 * one — attached in scoped mode, nothing enrolled yet — holds no body for its
 * key, as a standalone machine would, since no key is enrolled; the retention
 * pass still holds any body marked owed. Under a history-sync grant, enrolling a
 * repository later is meant to backfill what is still on disk.
 *
 * `settings.controlPlane` is the EFFECTIVE descriptor, as every forward path
 * reads it, so the record is bound to the endpoint the drain actually sends to.
 */
export function syncLaneRetentionOf(
  settings: WorkspaceSettings,
  resolved: ResolvedAttachmentScope | undefined,
): SyncLaneRetention {
  try {
    if (canSweepSyncLane(settings)) return { kind: 'sweep' };
    if (resolved?.mode !== 'scoped') return { kind: 'hold-all' };
    const raw = settings.attachmentScope;
    if (!isAttachmentScopeValid(raw, settings.controlPlane?.endpoint)) return { kind: 'hold-all' };
    const persisted = parseAttachmentScope(raw);
    if (persisted === undefined || !keptEveryEntry(raw, persisted)) return { kind: 'hold-all' };
    if (persisted.entries.some((entry) => !resolved.keys.has(entry.identity))) {
      return { kind: 'hold-all' };
    }
    // The list scopeFilterOf gives in scoped mode, read here rather than
    // through it: scopeFilterOf answers a throw with `[]`, and a record that
    // enrolls nothing never reached the keys above, so this read is the one a
    // throwing key set has to fail into the catch.
    return { kind: 'hold-keys', keys: [...resolved.keys].sort() };
  } catch {
    return { kind: 'hold-all' };
  }
}

/** True when validation kept every entry the record on disk carries. */
function keptEveryEntry(raw: unknown, parsed: AttachmentScope): boolean {
  return (
    typeof raw === 'object' &&
    raw !== null &&
    'entries' in raw &&
    Array.isArray(raw.entries) &&
    raw.entries.length === parsed.entries.length
  );
}

/**
 * How the attached deployment should be named on screen: the administrator's
 * label if one was supplied, else the raw endpoint. One function so every
 * surface names it the same way.
 */
export function controlPlaneName(connection: ControlPlaneConnection): string {
  return connection.label ?? connection.endpoint;
}

// Row shapes derived from the local Drizzle tables, so the mappers can never
// drift from the columns the local aka.db actually has. The SDK binds these by
// key with node:sqlite named params; the keys match the Drizzle property names.
export type EventRow = typeof events.$inferInsert;
export type FindingRow = typeof findings.$inferInsert;
export type ExceptionRow = typeof exceptions.$inferInsert;

// IngestEvent (the wire shape) -> events row. `occurred_at` is an epoch-millis
// integer column, so convert at the boundary; `metadata` is a JSON text column,
// so stringify it (or null).
export function toEventRow(event: IngestEvent): EventRow {
  return {
    id: event.id,
    sourceTool: event.sourceTool,
    kind: event.kind,
    occurredAt: isoToEpochMillis(event.occurredAt),
    contentHash: event.contentHash,
    content: event.content,
    metadata: event.metadata ? JSON.stringify(event.metadata) : null,
  };
}

// A DetectedFinding with the OSS-local-only finding_key correlation key already
// computed. Deliberately NOT part of the DetectedFinding zod contract (the
// public/API wire shape) — see drizzle/adherence.test.ts's "findings ≡
// BaseFindingRow + findingKey" guard: it is a local-only correlation key, not
// part of the public finding contract.
// Optional/nullable: only at-rest (worktree-scan) findings carry one — see
// @akasecurity/plugin-sdk's createPluginRuntime capture().
//
// `location` is local-only for the same reason: the masked excerpt is stored on
// this machine and never forwarded (see FindingLocation). So is `variableName`,
// the variable a detected secret is assigned to.
export type DetectedFindingWithKey = DetectedFinding & {
  findingKey?: string | null;
  location?: FindingLocation;
  variableName?: string;
};

// DetectedFinding (already masked + assigned id/eventId/actionTaken by the SDK)
// -> findings row. `span` is split into the span_start/span_end columns. The raw
// matched text never reaches this layer.
export function toFindingRow(finding: DetectedFindingWithKey): FindingRow {
  return {
    id: finding.id,
    eventId: finding.eventId,
    ruleId: finding.ruleId,
    category: finding.category,
    severity: finding.severity,
    spanStart: finding.span.start,
    spanEnd: finding.span.end,
    maskedMatch: finding.maskedMatch,
    actionTaken: finding.actionTaken,
    confidence: finding.confidence,
    findingKey: finding.findingKey ?? null,
  };
}

// --- meta data model row mappers -------------------------------------------
// The [Meta] Data Model tables (see ./meta.ts). Pure reshapers, like the two
// above: they take the content-addressed `id` already computed by the Node
// layer (`@akasecurity/persistence` — `@akasecurity/schema` stays Node-API-free), plus a
// capture-time `now` (epoch millis) for inventory lifecycle bookkeeping.
// JSON bags are stringified; the generated columns (os_version, harness_version)
// are derived by SQLite and never set here.

export type InventoryRow = typeof inventory.$inferInsert;
export type SourceProjectRow = typeof sourceProject.$inferInsert;
export type AuditEventRow = typeof auditEvents.$inferInsert;
export type ClassifiedDataRow = typeof classifiedData.$inferInsert;
export type InspectionDefinitionRow = typeof inspectionDefinitions.$inferInsert;
export type InspectionFindingRow = typeof inspectionFindings.$inferInsert;

// Meta row mappers for the single-node local store. Inventory
// FKs + tree pointers come pre-resolved on the input; `started_at`/`ended_at`/
// `first_seen`/`last_seen` are epoch-millis integers.
export function toInventoryRow(input: InventoryInput, id: string, now: number): InventoryRow {
  return {
    id,
    objectType: input.objectType,
    location: input.location ?? null,
    title: input.title ?? null,
    hostId: input.hostId ?? null,
    attributes: JSON.stringify(input.attributes),
    firstSeen: now,
    lastSeen: now,
  };
}

export function toSourceProjectRow(
  input: SourceProjectInput,
  id: string,
  now: number,
): SourceProjectRow {
  return {
    id,
    url: input.url,
    name: input.name ?? null,
    attributes: JSON.stringify(input.attributes),
    firstSeen: now,
    lastSeen: now,
  };
}

export function toAuditEventRow(input: AuditEventInput): AuditEventRow {
  return {
    id: input.id,
    parentId: input.parentId ?? null,
    rootSessionId: input.rootSessionId ?? null,
    eventType: input.eventType,
    hostId: input.hostId ?? null,
    harnessId: input.harnessId ?? null,
    sourceProjectId: input.sourceProjectId ?? null,
    startedAt: isoToEpochMillis(input.startedAt),
    endedAt: input.endedAt ? isoToEpochMillis(input.endedAt) : null,
    severity: input.severity ?? null,
    priority: input.priority ?? null,
    content: input.content ?? null,
    contentHash: input.contentHash ?? null,
    attributes: input.attributes ? JSON.stringify(input.attributes) : null,
  };
}

export function toClassifiedDataRow(input: ClassifiedDataInput, id: string): ClassifiedDataRow {
  return {
    id,
    class: input.class,
    label: input.label ?? null,
    attributes: input.attributes ? JSON.stringify(input.attributes) : null,
  };
}

export function toInspectionDefinitionRow(
  input: InspectionDefinitionInput,
  id: string,
): InspectionDefinitionRow {
  return {
    id,
    ruleId: input.ruleId,
    name: input.name,
    category: input.category,
    severity: input.severity,
    definition: input.definition,
    version: input.version,
  };
}

export function toInspectionFindingRow(input: InspectionFindingInput): InspectionFindingRow {
  return {
    id: input.id,
    auditEventId: input.auditEventId,
    inspectionDefinitionId: input.inspectionDefinitionId,
    classifiedDataId: input.classifiedDataId ?? null,
    spanStart: input.span.start,
    spanEnd: input.span.end,
    maskedMatch: input.maskedMatch,
    actionTaken: input.actionTaken,
    confidence: input.confidence,
    findingKey: input.findingKey ?? null,
    firstDetectedAt: input.firstDetectedAt ? isoToEpochMillis(input.firstDetectedAt) : null,
    line: input.line ?? null,
    col: input.col ?? null,
    context: input.context ? JSON.stringify(input.context) : null,
    variableName:
      input.variableName !== undefined && input.variableName.length <= MAX_VARIABLE_NAME_LENGTH
        ? input.variableName
        : null,
  };
}

// --- capture-path (recordCapture) mappers -----------------------------------
// The live hook capture path writes IngestEvent + DetectedFinding[] straight
// into the generalized audit_events/inspection_definitions/inspection_findings
// trio (see LocalDatabase.recordCapture in @akasecurity/persistence). These two
// mappers are the legacy-shape -> generalized-shape reshapers for that path,
// mirroring toEventRow/toFindingRow's role for the retired events/findings pair.

// IngestEvent -> the audit_events row's `attributes` bag for a capture leaf
// (prompt/response/code_change/tool_use). Every legacy EventMetadata key maps
// onto its snake_case CaptureAttributes name, EXCEPT `sessionId` — that becomes
// the row's `root_session_id`/`parent_id` FK, never an attribute (the same
// reason ToolCallInput/LlmCallInput carry `sessionId` as a top-level field
// rather than in their bags). `source_tool` has no metadata source of its own:
// it comes from the event's own `sourceTool` column, mirrored onto the bag
// because a capture-typed audit row has no equivalent column of its own.
export function toCaptureAttributes(event: IngestEvent): CaptureAttributes {
  const metadata = event.metadata;
  return {
    source_tool: event.sourceTool,
    ...(metadata?.repo !== undefined ? { repo: metadata.repo } : {}),
    ...(metadata?.filePath !== undefined ? { file_path: metadata.filePath } : {}),
    ...(metadata?.toolName !== undefined ? { tool_name: metadata.toolName } : {}),
    ...(metadata?.gitignored !== undefined ? { gitignored: metadata.gitignored } : {}),
    ...(metadata?.wholeFile !== undefined ? { whole_file: metadata.wholeFile } : {}),
    ...(metadata?.correlationId !== undefined ? { correlation_id: metadata.correlationId } : {}),
    ...(metadata?.traceId !== undefined ? { trace_id: metadata.traceId } : {}),
    ...(metadata?.exceptionIds !== undefined ? { exception_ids: metadata.exceptionIds } : {}),
    ...(metadata?.inspectionMs !== undefined ? { inspection_ms: metadata.inspectionMs } : {}),
    ...(metadata?.redactDegradedTo !== undefined
      ? { redact_degraded_to: metadata.redactDegradedTo }
      : {}),
    ...(metadata?.scanIncomplete !== undefined ? { scan_incomplete: metadata.scanIncomplete } : {}),
    // `model`/`turnIndex` have no dedicated CaptureAttributes field (no writer
    // has ever populated either), but every legacy metadata key still rides
    // the bag rather than being silently dropped — CaptureAttributes'
    // `.catchall(z.unknown())` carries the long tail.
    ...(metadata?.model !== undefined ? { model: metadata.model } : {}),
    ...(metadata?.turnIndex !== undefined ? { turn_index: metadata.turnIndex } : {}),
    // A blank id is omitted rather than stored: it is a join key and `''` joins
    // nothing. This runs on the local write path, which types the event but
    // never parses it, so EventMetadata's own `.min(1)` does not reach here.
    ...(metadata?.messageId !== undefined && metadata.messageId !== ''
      ? { message_id: metadata.messageId }
      : {}),
    ...(metadata?.conversationId !== undefined ? { conversation_id: metadata.conversationId } : {}),
    ...(metadata?.toolUseId !== undefined && metadata.toolUseId !== ''
      ? { tool_use_id: metadata.toolUseId }
      : {}),
    ...(metadata?.origin !== undefined ? { origin: metadata.origin } : {}),
  };
}

// The placeholder rule-definition version every capture-path finding mints
// under. DetectedFindingWithKey (the legacy findings/capture shape) carries no
// rule name or version — those exist only on the transcript reconciler's
// ToolCallInspection (see mask.ts's ScanFinding) — so this fixed literal is the
// closest available stand-in for a rule format that has, itself, so far only
// ever shipped as `specVersion: 1` (see Rule in rule.ts). Every finding for the
// same rule collapses onto ONE definition row: inspectionDefinitions.upsert is
// an idempotent upsert keyed on (ruleId, version).
// The rule-definition version a capture-path finding mints under. The capture
// shape (DetectedFindingWithKey) carries no real rule name/version, so the
// version is synthesized from the classification the finding arrived with.
// Folding category+severity into the version — hence into the content-addressed
// definition id (sha256 of ruleId + version) — means a pack update that
// reclassifies a rule mints a NEW definition row instead of being swallowed by
// the first-write-wins INSERT OR IGNORE, while re-detecting the SAME
// classification stays idempotent (same version -> same id). Mirrors the
// migration backfill's `unmigrated/<category>/<severity>` keying, so the live
// path and the copied history agree on definition identity.
export function captureDefinitionVersion(finding: DetectedFindingWithKey): string {
  return `capture/${finding.category}/${finding.severity}`;
}

// DetectedFindingWithKey -> the InspectionDefinitionInput its finding resolves
// against, at the capture path's coarser (ruleId-only) granularity. No display
// name is available at this boundary either, so the rule id doubles as its own
// name and `definition` carries only the bare identity — the same
// identity-only fallback style as the transcript reconciler's writeToolCall
// (`definition: JSON.stringify({ ruleId })`).
export function toCaptureDefinitionInput(
  finding: DetectedFindingWithKey,
): InspectionDefinitionInput {
  return {
    ruleId: finding.ruleId,
    version: captureDefinitionVersion(finding),
    name: finding.ruleId,
    category: finding.category,
    severity: finding.severity,
    definition: JSON.stringify({ ruleId: finding.ruleId }),
  };
}

// --- read-projection DTOs --------------------------------------------------
// Plain TS types (NOT zod schemas, NO `.meta({ id })`): these are the shapes the
// plugin's read surfaces (/findings, /health, /audit) and the
// DataGateway return. Registering them in Zod's global registry would leak them
// into the generated OpenAPI client (see the `.meta` id-leak gotcha), and
// no API route references them — so they stay as bare interfaces consumed by
// `@akasecurity/persistence` and `@akasecurity/plugin-sdk` alike, without a cross-package dep.

// A finding joined with its event, shaped for the read surfaces. occurredAt is
// re-materialized as ISO so the presentation layer never touches epochs. The raw
// secret is never here — only `maskedMatch`.
export interface FindingView {
  id: string;
  eventId: string;
  ruleId: string;
  category: string;
  severity: string;
  maskedMatch: string;
  actionTaken: ActionTaken;
  confidence: number;
  occurredAt: string;
  sourceTool: string;
  kind: string;
  // The variable the secret was assigned to, when it was detected in an
  // assignment.
  variableName?: string;
}

// A finding's match as the read surfaces print it: the masked value, prefixed
// by the variable it was assigned to when there is one. With `maxWidth`, the
// name is shortened (or dropped) to fit and the masked value is kept whole.
export function findingMatchLabel(
  view: Pick<FindingView, 'maskedMatch' | 'variableName'>,
  maxWidth?: number,
): string {
  const { maskedMatch, variableName } = view;
  if (variableName === undefined) return maskedMatch;
  const separator = ' = ';
  const room =
    maxWidth === undefined ? variableName.length : maxWidth - separator.length - maskedMatch.length;
  if (variableName.length <= room) return `${variableName}${separator}${maskedMatch}`;
  if (room < 2) return maskedMatch;
  return `${variableName.slice(0, room - 1)}…${separator}${maskedMatch}`;
}

export interface HealthSummary {
  findings: number;
  byAction: Record<ActionTaken, number>;
  // Whole-store open-findings count per severity. The store is append-only with
  // no resolution state yet, so every finding is "open" — these sum to `findings`.
  // The read surfaces' status bar reads its unreviewed tally from here (not from
  // whatever finding page a command happened to fetch), so the footer is stable
  // across /findings, /health and /recommend regardless of each command's limit.
  bySeverity: { critical: number; high: number; medium: number; low: number };
  // Fraction (0..1) of detection categories that have an enabled policy. Fresh
  // installs seed every category enabled (=1). Config-posture scoring is future.
  coverage: number;
}

export interface DayActivity {
  day: string; // YYYY-MM-DD (UTC)
  total: number;
  redacted: number;
  warned: number;
  blocked: number;
}

// One loaded detection pack, recorded into the local `installed_packs` table so
// the Detections dashboard can count detections/rules/active and compare the
// stored version against the registry ("global artifact") to flag updates. The
// plugin's standalone gateway upserts these on open from the SDK's bundled packs;
// `rules` is the snapshot persisted to rules_json (the per-pack rule count).
//
// Plugin-local — NO `.meta({ id })`, like every other type in this file: an id
// would register it in Zod's global registry and leak it into the
// generated OpenAPI client. No API route references it.
export interface InstalledPackInput {
  // Publisher handle the pack ships under (e.g. 'aka' for AKA-bundled library
  // packs). With packId it forms the (namespace, packId) upsert key.
  namespace: string;
  packId: string;
  version: string;
  name: string;
  // The rules actually loaded for this pack — snapshotted to rules_json.
  rules: Rule[];
  // The policy a FIRST install assigns (installed_packs.policy_id). Absent
  // leaves the pack unassigned, so its rules follow the category policies.
  defaultPolicyId?: BuiltinPolicyId | undefined;
}
