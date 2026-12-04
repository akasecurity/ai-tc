'use client';
import type {
  AttachmentMode,
  CredentialState,
  HistorySyncChange,
  HistorySyncConsentChoice,
  ManagedContext,
  ManagedSettingKey,
  ModelJudgeConsentChoice,
  WebChatAccountConsentChoice,
  WebChatCaptureConsentChoice,
  WebChatWithholding,
  WorkspaceSettings,
} from '@akasecurity/schema';
import {
  controlPlaneName,
  historySyncChangesSince,
  isAttached,
  isFieldManaged,
  isHistorySyncConsentStale,
  isHistorySyncConsentValid,
  isModelJudgeConsentValid,
  isVaultConsentValid,
  isWebChatAccountGrantValid,
  isWebChatCaptureConsentValid,
  managedByLabel,
  NO_MANAGED_CONTEXT,
} from '@akasecurity/schema';
import { Button, cn, Input } from '@akasecurity/ui-kit';
import type { ReactNode } from 'react';
import { useEffect, useState } from 'react';

import type { Choice } from '../shared/ChoiceGroup.tsx';
import { ChoiceGroup } from '../shared/ChoiceGroup.tsx';
import { ForwardingFlowDiagram } from './ForwardingFlowDiagram.tsx';
import { SETTINGS_SECTIONS, type SettingsSectionId } from './settings-sections.ts';
import { SettingsSection } from './SettingsSections.tsx';

// Enforcement is NOT configured here, and this section exists to say so rather
// than to offer a control.
//
// A global redact/warn preference used to sit on this page. It had not driven
// enforcement for some time — per-detection policies do — so it presented a
// choice with no effect, which is worse than no control at all: a user who set
// it to Warn believed they had changed what the plugin does. Every handling
// level now lives on one axis, assigned per detection on the Detections page.
export const HANDLING_SECTION_LABEL = 'Enforcement';

export const HANDLING_SECTION_DESCRIPTION =
  'What happens when a detection fires — Monitor, Warn, Redact, Redact & Vault or Block — is ' +
  'assigned per detection on the Detections page. There is no global handling setting: one ' +
  'detection can block while another only logs, and this page would not be able to say which.';

export const HANDLING_SECTION_LINK_LABEL = 'Configure detections';

// What happens when the handling a detection was assigned CANNOT be carried
// out. This is not the global handling setting the section above says does not
// exist, and the copy has to keep that distinction visible: it never chooses
// what a detection does, only what happens on a field where the chosen answer
// is unavailable.
//
// The case is narrow and concrete: masking text that EXECUTES would change what
// runs, and masking a URL would fetch something else — so on those fields a
// `redact` cannot be performed at all. Antigravity is the extreme, since its
// hook contract offers no way to rewrite any argument.
export const REDACT_FALLBACK_SECTION_LABEL = 'When masking is not possible';

// A host applies this choice only once it DECLARES which of its fields it
// cannot rewrite. Until it does, it refuses those calls on its own — every
// redact on Antigravity, an executable field on the other two — whatever is
// chosen here. That sentence is in the copy rather than in this comment for the
// reason the section above records: a choice the machine does not honour yet,
// presented as one it does, is the defect that removed the last control from
// this page. It moves as each host is wired, alongside that host's Known
// limitations, which is the authority on where it stands.
export const REDACT_FALLBACK_SECTION_DESCRIPTION =
  'Some fields cannot be masked in place: rewriting a shell command would change what runs, and ' +
  'rewriting a URL would fetch something else. A detection set to Redact cannot be carried out ' +
  'there, and this chooses what happens instead. It does not change what any detection is set ' +
  'to — only what happens where that answer cannot be applied. A plugin applies this once it ' +
  'reports which of its fields cannot be rewritten; until then it refuses those calls outright, ' +
  'and its Known limitations says where it stands.';

export const REDACT_FALLBACK_CHOICES: Choice<WorkspaceSettings['redactFallback']>[] = [
  {
    value: 'monitor',
    label: 'Let it through',
    description: 'The call runs with the value unmasked and the finding is recorded.',
  },
  {
    value: 'warn',
    label: 'Let it through, with a warning',
    description:
      'The call runs with the value unmasked, and the session is told what was found (default). ' +
      'A host with no channel to print on records the finding and shows nothing.',
  },
  {
    value: 'block',
    label: 'Block the call',
    description:
      'The call is refused and the message says what to remove. The stricter answer, and the one ' +
      'to pick if a request that has already left cannot be recalled.',
  },
];

// This is the same grant the /aka:setup wizard collects, and it is what gates the
// wizard's history sweep — READING local surfaces, nothing more. Sending what that
// sweep finds to the model API is gated by the separate Model-judge consent below,
// so the 'full' copy must point at that control rather than claim the egress for
// itself: a user who grants Full here has not authorized any send.
export const HISTORICAL_SECTION_LABEL = 'Historical access';

export const HISTORICAL_SECTION_DESCRIPTION =
  'Consent to inspect surfaces that existed before AKA was installed.';

export const HISTORICAL_CHOICES: Choice<WorkspaceSettings['historicalAccess']>[] = [
  {
    value: 'session-only',
    label: 'Session only',
    description: 'Only activity from after install is inspected (default — never assumed).',
  },
  {
    value: 'full',
    label: 'Full',
    description:
      'Pre-install surfaces (existing configs, history) may be scanned too. This grant covers ' +
      'reading them only — sending what the scan finds to the model API is the separate ' +
      'Model-judge consent below, which this one does not give. Switching back to Session ' +
      'only stops future scans; it cannot recall data already sent.',
  },
];

// The distinct consent for the /aka:setup model-judge egress — separate from
// historical access, which only governs READING local transcripts. This grants
// or revokes sending findings to the model API for triage.
type ModelJudgeChoice = 'granted' | 'revoked';

export const MODEL_JUDGE_SECTION_LABEL = 'Model-judge consent';

export const MODEL_JUDGE_SECTION_DESCRIPTION =
  'A separate consent from historical access: this governs whether the /aka:setup scan may ' +
  'send findings to the model API to sort real leaks from noise. Per finding that is the raw, ' +
  'unmasked value including any secret, about 120 characters of surrounding transcript text on ' +
  'either side of it, the rule, category, severity, masked value and confidence it was ' +
  'scored with, and a sequential counter the model echoes back. The file ' +
  'path is never sent, and any secrets in the surrounding context are masked before it goes. ' +
  'Revoking stops future scans; it cannot recall data already sent.';

export const MODEL_JUDGE_CHOICES: Choice<ModelJudgeChoice>[] = [
  {
    value: 'revoked',
    label: 'Not granted',
    description:
      'The setup scan will not send findings to the model API (default — never assumed).',
  },
  {
    value: 'granted',
    label: 'Granted',
    description:
      'The setup scan may send each finding — its raw, unmasked value including any secret, plus about 120 characters of surrounding context on either side of it with any secrets in that window masked — to the model API to sort real leaks from noise.',
  },
];

// The grant covering activity this machine recorded BEFORE it attached. What a
// live send could not deliver is sent later whether or not it is given. On a personal
// device that is the activity of the repositories and accounts enrolled on it
// (see the _SCOPED set below), and enrolling a repository under the grant also
// queues the captures still kept for it, including any recorded after attaching;
// an account's earlier captures are queued the same way. Separate from the
// attachment itself, which governs only what is recorded from now on, and
// separate again from historical access, which governs local READING.
type HistorySyncChoice = 'granted' | 'revoked';

export const HISTORY_SYNC_SECTION_LABEL = 'Unsent activity';

// The row's one-line summary, shown while it is collapsed.
export const HISTORY_SYNC_ROW_DESCRIPTION =
  'Whether activity this machine has not delivered may be sent later.';

export const HISTORY_SYNC_SECTION_DESCRIPTION =
  'Whether activity this machine has not delivered to the deployment it is attached to may be ' +
  'sent later: what was already recorded before it attached. It is sent as: which sessions ran and when, in which project, repo ' +
  'and branch, token usage and model per call, which tools were called with their inputs ' +
  'truncated and every detected secret already masked, the ids of the commits made while a ' +
  "session's git commands ran, what was detected in those inputs, and " +
  'the prompts, assistant replies and tool results themselves — for which a captured one ' +
  'INCLUDES ITS TEXT. What is masked in that text follows the policy assigned to ' +
  'the detection that flagged the value: it is masked only where that policy is redact or ' +
  'block, and under monitor or warn the value is sent as it was seen, as is everything outside ' +
  'a flagged span. No detection ships on redact or block, so on a default install nothing in that ' +
  'text is masked. Live sending is part of being attached and this setting does not change ' +
  'it: anything a live send could not deliver is kept and sent later either way. Sending ' +
  'happens in the background over later sessions. It also sends the exceptions you grant and ' +
  'the findings you dismiss on this machine, each with the reason you picked from the list — ' +
  'never the reason you type. Revoking stops what has not been sent; it cannot recall what has.';

export const HISTORY_SYNC_CHOICES: Choice<HistorySyncChoice>[] = [
  {
    value: 'revoked',
    label: 'Not shared',
    description:
      'Activity from before this machine attached is not sent (default — never assumed).',
  },
  {
    value: 'granted',
    label: 'Shared',
    description:
      'Activity from before this machine attached may be sent later — including the text of prompts, replies and tool results, in which a value is masked only where the detection that flagged it is set to redact or block — and so are the exceptions you grant and the findings you dismiss, with the reason you picked.',
  },
];

// The one-word form of HISTORY_SYNC_STALE_NOTICE, for the collapsed summary —
// same reason as VAULT_STALE_BADGE: the row shows the STORED answer ("Shared"),
// which is not what is happening, so the summary carries the contradiction.
export const HISTORY_SYNC_STALE_BADGE = 'Paused';

/**
 * The notice for a paused grant, worded from what THIS grant did not cover
 * (historySyncChangesSince), so it agrees with `aka sync-history` and `aka status`.
 */
export function historySyncStaleNotice(
  changes: readonly HistorySyncChange[],
  scoped: boolean,
): string {
  const tail =
    ' Sending is paused until you re-consent. Saving with "Shared" selected re-consents to the current version.';
  if (changes.includes('newer')) {
    return (
      'Your grant was recorded by a newer release of AKA than this one, which cannot vouch for what it covered.' +
      tail
    );
  }
  if (changes.length === 0) {
    return (
      'Your grant was recorded against an older version of this setting; the change sends nothing new from what is enrolled here.' +
      tail
    );
  }
  const parts = changes.map((c) =>
    c === 'backlog-text'
      ? scoped
        ? 'the text of what an enrolled repository recorded before you enrolled it, not only what a live send from one failed to deliver afterward'
        : 'the text of the activity recorded before this machine attached, not only what a live send failed to deliver afterward'
      : 'the exceptions you grant and the findings you dismiss, with the reason you picked',
  );
  return (
    `Your grant was recorded against an older version of this setting, which did not cover ${parts.join(', or ')}.` +
    tail
  );
}

/** The notice for a grant one version behind on a machine-wide attachment. */
export const HISTORY_SYNC_STALE_NOTICE = historySyncStaleNotice(['labels'], false);

/** The notice for a grant one version behind on a personal device. */
export const HISTORY_SYNC_STALE_NOTICE_SCOPED = historySyncStaleNotice([], true);

// The same row on a machine attached as a personal device, picked when the host
// reports `attachmentMode: 'scoped'`. Such a machine sends activity only from
// the repositories and accounts enrolled on it and from the Claude Code and
// Codex sessions of a work subscription it recognises (the grant's seed marks
// the captures of the enrolled repositories and accounts alone, and the drain
// reads with the same scope), so every string here names them and none describes the whole
// machine's backlog. Same payload, same masking rule, same two answers under
// the same labels: only the subject narrows. The payload-version tripwire in packages/schema names the twins of
// the three disclosure strings (the section description, the choices and the
// stale notice) beside the originals, so a payload change re-reads both. The
// row summary carries no payload claim and is not on that checklist.
export const HISTORY_SYNC_ROW_DESCRIPTION_SCOPED =
  'Whether activity the repositories and accounts enrolled here have not delivered may be sent later.';

export const HISTORY_SYNC_SECTION_DESCRIPTION_SCOPED =
  'Whether activity the repositories and accounts enrolled on this device have not delivered to ' +
  'the deployment it is attached to may be sent later. Activity anywhere else is not sent by ' +
  'this setting. What qualifies is some of what an enrolled repository or account recorded ' +
  'here before you enrolled it, sent as: ' +
  'which sessions ran and when, in which project, repo and branch, token usage and model per ' +
  'call, which tools were called with their inputs truncated and every detected secret ' +
  "already masked, the ids of the commits made while a session's git commands ran, what was " +
  'detected in those inputs, and the prompts, assistant replies and ' +
  'tool results themselves — for which a captured one INCLUDES ITS TEXT. What is masked in ' +
  'that text follows the policy assigned to the detection that flagged the value: it is ' +
  'masked only where that policy is redact or block, and under monitor or warn the value is ' +
  'sent as it was seen, as is everything outside a flagged span. No detection ships on redact ' +
  'or block, so on a default install nothing in that text is masked. Live sending from ' +
  'enrolled repositories and accounts, and from Claude Code and Codex sessions signed in to a ' +
  'work subscription that this device recognises, is part of being attached and this setting ' +
  'does not change it: anything a live send from any of them could not deliver is kept and sent ' +
  'later either way. With nothing enrolled and no work subscription recognised, no activity is ' +
  'sent. Sending happens in the background over later ' +
  'sessions. Revoking stops what has not been sent; it cannot recall what has.';

export const HISTORY_SYNC_CHOICES_SCOPED: Choice<HistorySyncChoice>[] = [
  {
    value: 'revoked',
    label: 'Not shared',
    description:
      'What an enrolled repository or account recorded before you enrolled it is not sent (default — never assumed).',
  },
  {
    value: 'granted',
    label: 'Shared',
    description:
      'Some of what the repositories and accounts enrolled here recorded before you enrolled them may be sent later — including the text of prompts, replies and tool results, in which a value is masked only where the detection that flagged it is set to redact or block. Activity anywhere else is not sent by this setting.',
  },
];

// The grant covering what the browser extension may write down from a web chat.
// Its own consent rather than a corner of an existing one, because it records a
// class of thing nothing recorded before: per-turn model and token metadata, the
// tool calls a reply made, and the reply's own text.
type WebChatChoice = 'granted' | 'revoked';

export const WEB_CHAT_SECTION_LABEL = 'Web chat capture';

// The full disclosure, shown in the expanded body. Four things it has to do,
// and the last is the one easiest to lose:
//
//   name every class of thing the grant covers, rather than "records your chats"
//   qualify the reply text by the mode in force — the stored `responses` answer
//     decides which replies are kept, and this page has no control for it
//   qualify the MASKING by the same standard the history-sync row states above,
//     because it is the same mechanism: stored text is masked only where the
//     detection that flagged the value resolves to redact or stronger, and
//     no detection ships on redact or block. "Masked at every detected span" would
//     promise a default install a protection it does not have
//   keep ENFORCEMENT out of the bargain. Blocking, redaction and warnings on
//     what a user sends are not gated on this grant, so a machine that never
//     answers is protected exactly as before. Copy implying otherwise tells a
//     user they are turning protection off.
//
// It also declines to say the recording stays on this machine: an attached
// machine forwards what it records to its deployment like any other activity,
// and that reader is the one who most needs to be told.
export const WEB_CHAT_SECTION_DESCRIPTION =
  'Permission for the AKA browser extension to record what it observes on a web chat — ChatGPT ' +
  'and Claude.ai. Per assistant turn it may record the model, the token counts the site reported, ' +
  'and the name of each tool call the reply made with its salient argument masked; plus the reply ' +
  'text itself, for the replies this machine is set to keep — by default only a reply a scan ' +
  'found something in. What is masked in that text follows the policy assigned to the detection ' +
  'that flagged the value: it is masked only where that policy is redact, vault or block, and ' +
  'under monitor or warn the value is stored as it was seen, as is everything outside a flagged ' +
  'span. No detection ships on redact or block, so on a default install nothing in that text is ' +
  'masked. Except on a personal device, or on a machine whose control-plane credential AKA ' +
  'cannot read, which never record them, your own messages are already recorded and this grant ' +
  'does not widen that; account, plan and quota data are not covered by it. What is recorded ' +
  'goes to the local store under ' +
  '~/.aka, and on a machine attached to a deployment it is forwarded there like any other ' +
  'activity — this grant opens no outbound path of its own. It covers what is written down, not ' +
  'what is protected: blocking, redaction and warnings on what you send run whether or not it is ' +
  'given. Revoking stops future recording; it does not erase what is already stored.';

export const WEB_CHAT_CHOICES: Choice<WebChatChoice>[] = [
  {
    value: 'revoked',
    label: 'Not granted',
    description:
      'The extension records nothing new from a web chat — no per-turn metadata and no reply ' +
      'text (default — never assumed). Enforcement is unaffected: what you send is still ' +
      'blocked, redacted or warned on exactly as before.',
  },
  {
    value: 'granted',
    label: 'Granted',
    description:
      'The extension may record per-turn model, token and masked tool-call metadata, and may ' +
      'store the assistant reply text this machine is set to keep under ~/.aka — in which a ' +
      'value is masked only where the detection that flagged it is set to redact, vault or ' +
      'block, and detections ship on monitor or warn, none on redact or block.',
  },
];

// The one-word form of WEB_CHAT_STALE_NOTICE, for the collapsed summary — same
// reason as VAULT_STALE_BADGE: the row shows the STORED answer ("Granted"),
// which is not what is in force, so the summary carries the contradiction.
//
// "Expired" rather than the siblings' "Paused" deliberately. Paused states what
// is HAPPENING, and this surface records an answer; what acts on it is the
// browser extension's own recording path. What this badge can say truthfully is
// that the grant no longer counts.
export const WEB_CHAT_STALE_BADGE = 'Expired';

export const WEB_CHAT_STALE_NOTICE =
  'Your grant was recorded against an older version of this setting, which covered less than is ' +
  'recorded now, so it no longer counts as consent. Saving with "Granted" selected re-consents ' +
  'to the current version.';

// The few-word form of a withheld machine's notice, for the collapsed summary,
// shown only while a valid grant reads "Granted" there: the stored answer is
// then not the one in force, which is what a row alert is for. Per reason,
// because a personal device still records in the accounts enrolled on it.
export const WEB_CHAT_WITHHELD_BADGES: Record<WebChatWithholding, string> = {
  'personal-device': 'Enrolled accounts only',
  'unreadable-attachment': 'Not recording',
};

// What the web-chat row says on a machine whose browser extension records
// less from a web chat than this grant says, or nothing. Total over the
// reasons, so a new one fails to compile until it is worded here.
export const WEB_CHAT_WITHHELD_NOTICES: Record<WebChatWithholding, string> = {
  'personal-device':
    'This machine is attached as a personal device, so the extension records a web chat only in a ' +
    'claude.ai account enrolled with `aka enroll --account`: its replies, with their tool calls ' +
    'and token usage. Prompts you type are not recorded, and nothing from any other account or ' +
    'site is. What you send is still blocked, redacted or warned on.',
  'unreadable-attachment':
    'This machine holds a control-plane credential AKA cannot read, so the extension records ' +
    'nothing from a web chat whatever this is set to, until the attachment is repaired. What you ' +
    'send is still blocked, redacted or warned on.',
};

export const WEB_CHAT_ACCOUNT_SECTION_LABEL = 'Web chat accounts';

// The account grant's disclosure. What it records is small and has to be named
// exactly: an account key, and when it was first and last seen. It is a
// separate grant from capture, so the copy also says it records nothing from a
// chat and does not turn capture on.
export const WEB_CHAT_ACCOUNT_SECTION_DESCRIPTION =
  'Permission for the AKA browser extension to record which claude.ai account each chat is ' +
  'signed in to: the organization id the chat’s own requests name, and when it was first and ' +
  'last seen, so `aka enroll --list-detected` can list the accounts for enrolling. Nothing from ' +
  'the chat is recorded with it, nor any account name or email, and the record is kept in ' +
  '~/.aka and never sent anywhere. It does not turn web chat capture on. Revoking stops ' +
  'recording and deletes the record.';

export const WEB_CHAT_ACCOUNT_CHOICES: Choice<WebChatChoice>[] = [
  {
    value: 'revoked',
    label: 'Not granted',
    description:
      'Which accounts the extension sees is not recorded (default — never assumed). The extension ' +
      'popup still names the account a tab is signed in to.',
  },
  {
    value: 'granted',
    label: 'Granted',
    description:
      'Each claude.ai account the extension sees is recorded under ~/.aka by its organization id, ' +
      'with when it was seen, for `aka enroll --list-detected`.',
  },
];

// A grant recorded against another consent version no longer authorizes
// anything — the version moved because what is recorded widened. The row still
// has to say the grant is there and dormant, and that re-saving re-consents at
// the current version.
export function webChatCaptureStale(webChatCapture: WorkspaceSettings['webChatCapture']): boolean {
  return (
    webChatCapture?.consent !== undefined && !isWebChatCaptureConsentValid(webChatCapture.consent)
  );
}

// This is a custody change from one-way redaction: with the grant, a detected
// value survives as recoverable ciphertext instead of being destroyed. The form
// only ever emits the choice string — the grant object itself (acknowledgedAt,
// version) is stamped by the server action, never built client-side.
export const VAULT_SECTION_LABEL = 'Reversible secret vault';

// A CAPABILITY grant, not an enforcement switch — and the distinction is the
// whole point of this section's wording. It used to be both: turning it on made
// every redaction on the machine reversible at once, which meant the same
// "Redact" assignment did two materially different things depending on a
// setting three pages away. Which detections keep a recoverable copy is now the
// Redact & Vault archetype on the Detections page. What survives here is the
// custody consent that archetype needs — permission to hold recoverable copies
// at all. Both are required: without this grant, a detection set to Redact &
// Vault degrades to one-way Redact rather than failing or silently vaulting.
export const VAULT_SECTION_DESCRIPTION =
  'Permission for AKA to keep recoverable copies of what it redacts. This grant does not by ' +
  'itself vault anything — a detection has to be set to Redact & Vault on the Detections page. ' +
  'Without the grant, those detections fall back to one-way Redact.';

export type VaultConsentChoice = 'off' | 'on';

export const VAULT_CHOICES: Choice<VaultConsentChoice>[] = [
  {
    value: 'off',
    label: 'Off (default)',
    description:
      'Nothing recoverable is stored. Detections set to Redact & Vault fall back to one-way ' +
      'Redact, so values are destroyed as they are redacted.',
  },
  {
    value: 'on',
    label: 'Allow vaulting',
    description:
      'A detected value is replaced by a pointer, and an encrypted, recoverable copy is ' +
      'kept in the local vault under ~/.aka — this machine holds recoverable copies of ' +
      'detected secrets, encrypted at rest. The pointers written into files and ' +
      'transcripts show where each secret is used, and which places share the same ' +
      'secret, to anyone who can read those files. Switching back to Off stops new ' +
      'vaulting but does not erase what is already stored — purging the vault from the ' +
      "dashboard's Vault page is what erases it.",
  },
];

// The stored grant maps to the form choice: a recorded consent renders as 'on',
// an absent one as 'off'.
export const INLINE_REVEAL_SECTION_LABEL = 'Inline reveal in the terminal';

export const INLINE_REVEAL_SECTION_DESCRIPTION =
  "How a vault pointer renders inside Claude's on-screen replies. Display-only — the " +
  'transcript and what the model sees always keep the pointer.';

/** The horizon's legal range — `BodyRetention`'s own, restated nowhere else. */
export const RETAIN_DAYS_MIN = 1;
export const RETAIN_DAYS_MAX = 3650;

export type BodyExpiryChoice = 'on' | 'off';

export const RETAIN_DAYS_ERROR = `Enter a whole number of days, ${String(RETAIN_DAYS_MIN)}\u2013${String(RETAIN_DAYS_MAX)}.`;

export const BODY_EXPIRY_LABEL = 'Expire captured bodies';
export const BODY_EXPIRY_DESCRIPTION =
  'Clear the stored text of old captures, keeping the events and their findings.';

export const BODY_EXPIRY_CHOICES: Choice<BodyExpiryChoice>[] = [
  {
    value: 'off',
    label: 'Keep everything',
    description: 'Bodies are kept for as long as the store lives.',
  },
  {
    value: 'on',
    label: 'Expire after a horizon',
    description:
      'Clear bodies past the horizon below. The events, their severities and every finding stay.',
  },
];

export const INLINE_REVEAL_CHOICES: Choice<WorkspaceSettings['vaultInlineReveal']>[] = [
  {
    value: 'masked',
    label: 'Masked badge (default)',
    description:
      'Pointers render as a masked badge (category and partial value). No raw value is ' +
      'resolved and nothing is written to the audit trail.',
  },
  {
    value: 'full',
    label: 'Full reveal',
    description:
      'Pointers resolve to the real value on screen, capped at two per message and never ' +
      'inside code blocks or quotes. The risk is real: anything the model is induced to ' +
      'mention renders in plaintext where it can be shoulder-surfed, screen-shared, or ' +
      'copy-pasted onward. Every reveal is audited.',
  },
  {
    value: 'off',
    label: 'Off',
    description: 'Replies are not modified; pointers show as-is.',
  },
];

export function vaultChoiceOf(vaultConsent: WorkspaceSettings['vaultConsent']): VaultConsentChoice {
  return vaultConsent ? 'on' : 'off';
}

// A grant recorded against an older consent version no longer authorizes
// vaulting — the version bump means what the vault does has widened since the
// user agreed. The form still derives 'on' (a grant exists) but must say the
// grant is dormant and re-saving re-consents at the current version.
export function vaultConsentStale(vaultConsent: WorkspaceSettings['vaultConsent']): boolean {
  return vaultConsent !== undefined && !isVaultConsentValid(vaultConsent);
}

// The one-word form of VAULT_STALE_NOTICE, for the collapsed summary. The row
// says "Allow vaulting" there, which is the stored answer and NOT what is
// happening, so the summary has to carry the contradiction itself.
export const VAULT_STALE_BADGE = 'Paused';

export const VAULT_STALE_NOTICE =
  'Your grant was recorded against an older version of the vault — vaulting is paused ' +
  'until you re-consent. Saving with "Allow vaulting" selected re-consents to the current version.';

// One collapsible settings row: the label and the CURRENT answer are always
// visible, the options only when opened.
//
// This is the shape of the declutter. Five sections rendered every option of
// every setting at once — twelve radio cards and roughly three thousand
// characters of prose before the user had made a single decision — so the state
// actually in force was the one thing the page did not show. Native
// details/summary rather than a built disclosure: it is keyboard-accessible and
// screen-reader-announced without a behaviour to get wrong.
function SettingRow<T extends string>({
  label,
  description,
  name,
  choices,
  value,
  onChange,
  managed,
  notice,
  alert,
  defaultOpen,
  children,
}: {
  label: string;
  description: string;
  name: string;
  choices: Choice<T>[];
  value: T;
  onChange: (value: T) => void;
  managed?: string | undefined;
  notice?: ReactNode;
  // A short warning shown on the SUMMARY, so a collapsed row can still say that
  // its stated answer is not the one in force.
  alert?: string | undefined;
  defaultOpen?: boolean | undefined;
  children?: ReactNode;
}) {
  const current = choices.find((c) => c.value === value);
  const headingId = `${name}-label`;
  return (
    <details
      className="group border-b border-border last:border-b-0"
      data-slot="setting-row"
      // A row carrying a warning opens itself. Collapsing is for reducing noise,
      // and a warning is not noise: the vault stale-grant notice was always
      // visible before this page collapsed, and hiding it would mean a user
      // reads "Allow vaulting" on a machine where vaulting is paused.
      open={defaultOpen === true}
    >
      <summary className="flex cursor-pointer list-none items-start gap-3 px-4 py-3 hover:bg-surface-2">
        <ChevronRight />
        <span className="flex-1">
          <span id={headingId} className="block text-sm font-medium text-text">
            {label}
          </span>
          <span className="mt-0.5 block text-xs text-text-3">{description}</span>
        </span>
        {/* The answer in force, so scanning the page reads the posture without
            opening anything. Managed rows say who decided instead. */}
        {alert !== undefined && (
          <span
            className="shrink-0 rounded-full bg-sev-high-fill px-2 py-0.5 text-xs font-medium text-sev-high-ink"
            data-slot="row-alert"
          >
            {alert}
          </span>
        )}
        {managed === undefined ? (
          <span className="shrink-0 text-xs font-medium text-text-2" data-slot="current-value">
            {current?.label ?? value}
          </span>
        ) : (
          <span
            className="shrink-0 rounded-full bg-surface-2 px-2 py-0.5 text-xs text-text-3"
            data-slot="managed-badge"
            title={managed}
          >
            {current?.label ?? value} · locked
          </span>
        )}
      </summary>
      <div className="px-4 pb-4 pl-11 pt-3">
        {notice}
        {managed !== undefined && (
          <p className="mb-3 text-xs text-text-3" data-slot="managed-notice">
            {managed}. This setting cannot be changed here.
          </p>
        )}
        <fieldset disabled={managed !== undefined} className="contents">
          <ChoiceGroup
            name={name}
            labelledBy={headingId}
            choices={choices}
            value={value}
            onChange={onChange}
            disabled={managed !== undefined}
          />
        </fieldset>
        {children}
      </div>
    </details>
  );
}

function ChevronRight() {
  return (
    <svg
      className="size-4 shrink-0 text-text-3 transition-transform group-open:rotate-90"
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      aria-hidden="true"
    >
      <path d="M6 4l4 4-4 4" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

/** A titled group of setting rows. Gives the page an outline to skim. */
function SettingGroup({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h2 className="mb-2 text-label font-semibold uppercase tracking-wider text-text-3">
        {title}
      </h2>
      <div className="overflow-hidden rounded-xl border border-border bg-surface">{children}</div>
    </section>
  );
}

/** The sections the form has rows in: its save bar belongs to each of them. */
const FORM_SECTIONS: readonly SettingsSectionId[] = [
  'data-access',
  'web-chat',
  'enforcement',
  'vault',
  'storage',
];

const ALL_SECTIONS: readonly SettingsSectionId[] = SETTINGS_SECTIONS.map((section) => section.id);

/** `1 setting` / `3 settings`, so the sentence below reads in either case. */
const settings = (count: number): string =>
  count === 1 ? '1 setting' : `${String(count)} settings`;

/**
 * The line rendered when an administrator's file names settings this build does
 * not know — pinned, locked, or both. Such a name is dropped rather than
 * failing the whole file (which would run the machine unmanaged), and this is
 * the one place that says an administrative decision exists which is not being
 * applied. Counts rather than the names: the names are the administrator's to
 * fix, in the file, and this component is a client component, so `ManagedContext`
 * carries only the counts and the names never cross to the browser.
 *
 * PINS AND LOCKS ARE COUNTED SEPARATELY inside one sentence. Two sentences read
 * worse and a single merged count reads wrong: an unapplied lock leaves a
 * control the administrator meant to freeze still editable, while an unapplied
 * pin leaves a default they meant to set unset. Those send an administrator to
 * different lines of their own file, so the sentence has to keep them apart
 * even though the remedy — update AKA — is the same one.
 */
export function managedUnrecognizedNotice(context: ManagedContext): string | undefined {
  const locks = context.unknownLockedCount ?? 0;
  const pins = context.unknownValueCount ?? 0;
  if (!context.present || locks + pins === 0) return undefined;
  const who = context.organization ?? 'Your organization';
  const clauses = [
    ...(pins > 0 ? [`pins ${settings(pins)}`] : []),
    ...(locks > 0 ? [`locks ${settings(locks)}`] : []),
  ];
  const what = locks + pins === 1 ? 'it' : 'them';
  return `${who} ${clauses.join(' and ')} this version of AKA does not recognize. Update AKA to apply ${what}.`;
}

export interface WorkspaceSettingsFormViewProps {
  settings: WorkspaceSettings;
  // What an administrator has pinned, and which of those the user may not
  // change. Absent context ⇒ an unmanaged machine, every control editable.
  managed?: ManagedContext;
  // Both consents are plain answers, not the stored records: acknowledgement
  // timestamps and versions are stamped server-side, so a client-supplied one
  // would only be discarded. Both carry THREE answers — granted, revoked, and
  // 'unchanged' for a row this save did not touch.
  //
  // `policy` is deliberately absent. Enforcement is per detection now; see
  // HANDLING_SECTION_DESCRIPTION.
  onSave: (
    changes: Pick<
      WorkspaceSettings,
      'historicalAccess' | 'vaultInlineReveal' | 'redactFallback' | 'bodyRetention'
    > & {
      modelJudgeConsent: ModelJudgeConsentChoice;
      // THREE answers, not two — see HistorySyncConsentChoice. 'unchanged' is
      // what an unrelated save sends, so it asserts nothing about this grant.
      historySyncConsent: HistorySyncConsentChoice;
      vaultConsent: VaultConsentChoice;
      // THREE answers again, and for the reason the two above carry: an
      // untouched row must be able to say "leave it alone", or an unrelated save
      // re-stamps this grant's acknowledgedAt — or deletes it outright the
      // moment its consent version is bumped.
      webChatCaptureConsent: WebChatCaptureConsentChoice;
      // The account grant, three answers for the same reason.
      webChatAccountConsent: WebChatAccountConsentChoice;
    },
  ) => void;
  // Register this machine against an organization's deployment, and undo that.
  // Both optional: a build with no transport plugged in renders the connection
  // state read-only rather than offering an action that cannot complete.
  //
  // `mode` is the device kind the form carries — `scoped` for a personal device,
  // `machine` for an organization's — and is passed only when it carries one. On
  // a machine held to machine-wide (`machineOnly`) the form offers no choice and
  // passes none: the host decides that case from its own server-side read.
  onAttach?: (endpoint: string, label: string, accessKey: string, mode?: AttachmentMode) => void;
  onDetach?: () => void;
  // Whether the credential half of the attachment is usable, read locally by
  // the host (`readControlPlaneCredentialState`). OPTIONAL, and its absence
  // means "not reported" rather than "fine": a host that cannot read the file
  // leaves the surface exactly as it was instead of accusing a working machine
  // of being broken. Ignored entirely while standalone, where having no
  // credential is the ordinary state and not a fault.
  credentialState?: CredentialState;
  // Whether an administrator holds this machine's connection where it is: its
  // mode is locked or PINNED, so the next read would undo a detach from here —
  // or an attach, on a machine held standalone. A pin with no lock leaves
  // `managed.lockedFields` empty, so the row cannot see it for itself; the host
  // reads it through the same decision its attach and detach actions refuse on,
  // and the row withholds those controls exactly as it does under a lock.
  // Absent reads as not held, and a lock on `runMode` withholds them either way.
  connectionHeld?: boolean;
  // The mode of the attachment's credential when that credential is usable for
  // the connection the settings name, read by the host
  // (`readControlPlaneAttachmentMode`) and passed ALONE: the credential itself
  // never reaches this view. Absent means "not reported", and an attached row
  // then describes the machine-wide case, the one that claims MORE is sent,
  // never less. The attach form also uses it as its only default: the endpoint
  // typed must be the one the settings name.
  attachmentMode?: AttachmentMode | undefined;
  // Whether this machine may attach machine-wide only: an administrator locks
  // or pins its connection, so a scoped attach is refused. Decided by the host
  // on the rule its attach action refuses on; the form then offers no choice.
  // Absent reads as not held, and the action refuses a scoped attach either way.
  machineOnly?: boolean | undefined;
  // Why the browser extension records nothing from a web chat on this machine,
  // read by the host (`webChatWithholding`). Absent when it records as usual,
  // and the web-chat row then says nothing more than the grant.
  webChatWithheld?: WebChatWithholding | undefined;
  // Where "Configure detections" points. Injected rather than hardcoded so this
  // package stays router-agnostic.
  detectionsHref?: string;
  busy?: boolean;
  error?: string | null;
  saved?: boolean;
}

/**
 * The workspace settings editor — the web twin of the `/aka:setup` wizard's
 * consent questions, plus the machine's connection state.
 *
 * Grouped rather than flat, and collapsed rather than fully expanded, because
 * what a user needs from this page most of the time is to READ the posture in
 * force. Every option of every setting rendered at once put that answer behind
 * three thousand characters of prose.
 */
export function WorkspaceSettingsFormView({
  settings,
  managed = NO_MANAGED_CONTEXT,
  onSave,
  onAttach,
  onDetach,
  credentialState,
  connectionHeld,
  attachmentMode,
  machineOnly,
  webChatWithheld,
  detectionsHref = '/detections',
  busy,
  error,
  saved,
}: WorkspaceSettingsFormViewProps) {
  const [historicalAccess, setHistoricalAccess] = useState(settings.historicalAccess);
  // Validity, not presence: this is the same predicate the judge gate uses, so a
  // consent recorded against an older payload version renders as "Not granted"
  // (which is how the judge treats it) instead of showing a green "Granted" for
  // a grant that no longer authorizes anything. Deriving `dirty` from the same
  // value also keeps re-granting a stale consent a single save.
  const initialModelJudge: ModelJudgeChoice = isModelJudgeConsentValid(settings.modelJudgeConsent)
    ? 'granted'
    : 'revoked';
  const [modelJudge, setModelJudge] = useState<ModelJudgeChoice>(initialModelJudge);
  // Tracked for the same reason as the history-sync row below: this form submits
  // every field on every save, so an untouched row must be able to say so.
  const [modelJudgeTouched, setModelJudgeTouched] = useState(false);
  const answerModelJudge = (choice: ModelJudgeChoice): void => {
    setModelJudgeTouched(true);
    setModelJudge(choice);
  };
  // VALIDITY, not presence — and the vault row's shape is deliberately NOT
  // copied here, because the two grants fail in opposite directions.
  //
  // The submit handler sends `historySyncConsent: historySync === 'granted'`
  // unconditionally, so whatever this seeds is what an unrelated Save asserts.
  // Seeding a stale grant as 'granted' would therefore let a user who opened
  // Settings to change something else stamp a fresh v2 grant by clicking Save —
  // silently re-consenting to a WIDENED payload they never affirmed, on the one
  // grant whose entire reason to carry a version is that widening re-asks rather
  // than assumes. That is the failure that matters; the other direction only
  // discards a grant that already authorizes nothing.
  //
  // So a stale grant reads 'Not shared', and the row carries the paused badge
  // and the notice saying why. Selecting 'Shared' is then an ordinary edit — it
  // differs from this seed, so it enables Save on its own and re-consents in one
  // save, with no staleness clause needed in `dirty`. The difference from the
  // pre-v2 code is not the seed but the badge and notice beside it: before, a
  // stale grant read 'Not shared' with nothing to explain it.
  //
  // Endpoint still matters, and `isHistorySyncConsentStale` is false for a grant
  // naming a DIFFERENT deployment, so one of those shows no paused badge at all:
  // re-consenting in place must never be offered for a grant the user gave to
  // somebody else's endpoint.
  const initialHistorySync: HistorySyncChoice = isHistorySyncConsentValid(
    settings.historySyncConsent,
    settings.controlPlane?.endpoint,
  )
    ? 'granted'
    : 'revoked';
  const [historySync, setHistorySync] = useState<HistorySyncChoice>(initialHistorySync);
  // Whether the user actually answered this row in this session. A seed cannot
  // stand in for an answer: both seeds are wrong for a stale grant, so what the
  // save needs to know is not which way the row reads but whether it was touched.
  const [historySyncTouched, setHistorySyncTouched] = useState(false);
  const answerHistorySync = (choice: HistorySyncChoice): void => {
    setHistorySyncTouched(true);
    setHistorySync(choice);
  };
  // Read once: the row's badge, its default-open state and `dirty` must all
  // agree about staleness, and three separate calls could not disagree loudly.
  const historySyncStale = isHistorySyncConsentStale(
    settings.historySyncConsent,
    settings.controlPlane?.endpoint,
  );
  // The history row's wording. The backlog the grant covers on a personal device
  // is what its enrolled repositories and accounts recorded, so on one the row
  // names those; anything else, a mode the host did not report included, keeps
  // the machine-wide wording, which says more is sent, never less (the
  // convention `attachmentMode` documents).
  const historyScoped = attachmentMode === 'scoped';
  // VALIDITY, not presence, and TOUCHED rather than a seed comparison — the
  // model-judge row's shape, for the same two reasons. A grant recorded against
  // another version authorizes nothing, so it must not render as "Granted"; and
  // a seed cannot stand in for an answer, because both seeds are wrong for a
  // stale grant.
  const initialWebChat: WebChatChoice = isWebChatCaptureConsentValid(
    settings.webChatCapture?.consent,
  )
    ? 'granted'
    : 'revoked';
  const [webChat, setWebChat] = useState<WebChatChoice>(initialWebChat);
  const [webChatTouched, setWebChatTouched] = useState(false);
  const answerWebChat = (choice: WebChatChoice): void => {
    setWebChatTouched(true);
    setWebChat(choice);
  };
  // Read once: the badge and the row's default-open state must agree about
  // staleness, and two separate calls could not disagree loudly.
  const webChatStale = webChatCaptureStale(settings.webChatCapture);
  // The account grant: validity seeds the row, and only a touched row sends an
  // answer, as above.
  const initialWebChatAccount: WebChatChoice = isWebChatAccountGrantValid(settings.webChatCapture)
    ? 'granted'
    : 'revoked';
  const [webChatAccount, setWebChatAccount] = useState<WebChatChoice>(initialWebChatAccount);
  const [webChatAccountTouched, setWebChatAccountTouched] = useState(false);
  const answerWebChatAccount = (choice: WebChatChoice): void => {
    setWebChatAccountTouched(true);
    setWebChatAccount(choice);
  };
  // The row is for enrolling, which only a personal device does, so it is shown
  // there; and wherever the grant is on, so it can always be revoked here. A
  // hidden row sends 'unchanged'.
  const showWebChatAccount = attachmentMode === 'scoped' || initialWebChatAccount === 'granted';
  // A valid grant on a machine that records less from a web chat than it says.
  const webChatInert =
    webChatWithheld !== undefined && isWebChatCaptureConsentValid(settings.webChatCapture?.consent);
  const [vaultConsent, setVaultConsent] = useState(vaultChoiceOf(settings.vaultConsent));
  const [inlineReveal, setInlineReveal] = useState(settings.vaultInlineReveal);
  const [redactFallback, setRedactFallback] = useState(settings.redactFallback);
  const [bodyExpiry, setBodyExpiry] = useState<BodyExpiryChoice>(
    settings.bodyRetention.enabled ? 'on' : 'off',
  );
  // Held as the RAW string the user is typing, not as a number. Parsing on every
  // keystroke cannot represent a half-typed or emptied field, so it either
  // fights the caret or silently substitutes a horizon nobody asked for — on a
  // control that decides what gets destroyed.
  const [retainDaysText, setRetainDaysText] = useState(String(settings.bodyRetention.retainDays));
  const retainDays = Number(retainDaysText);
  const retainDaysValid =
    retainDaysText.trim() !== '' &&
    Number.isInteger(retainDays) &&
    retainDays >= RETAIN_DAYS_MIN &&
    retainDays <= RETAIN_DAYS_MAX;

  // One helper rather than a check per row: a locked field must render the same
  // way everywhere, and an inline conditional per section is how one of them
  // ends up editable.
  const lockOn = (key: ManagedSettingKey): string | undefined =>
    isFieldManaged(managed, key) ? managedByLabel(managed) : undefined;
  const unrecognized = managedUnrecognizedNotice(managed);

  const dirty =
    historicalAccess !== settings.historicalAccess ||
    bodyExpiry !== (settings.bodyRetention.enabled ? 'on' : 'off') ||
    (retainDaysValid && retainDays !== settings.bodyRetention.retainDays) ||
    modelJudge !== initialModelJudge ||
    historySync !== initialHistorySync ||
    vaultConsent !== vaultChoiceOf(settings.vaultConsent) ||
    inlineReveal !== settings.vaultInlineReveal ||
    redactFallback !== settings.redactFallback ||
    // A stale grant renders as 'on' but authorizes nothing; keeping 'on'
    // selected and saving is the documented one-save re-consent, so staleness
    // itself must enable Save.
    (vaultConsent === 'on' && vaultConsentStale(settings.vaultConsent)) ||
    // TOUCHED, not changed. A stale grant seeds 'revoked', so re-affirming
    // 'Not shared' matches the seed and moves no comparison above — Save stayed
    // disabled and the badge could not be dismissed by DECLINING. Selecting
    // 'Shared' always enabled Save, per the seed's own comment above; the defect
    // was narrower than "however the user answered" and is worth stating as the
    // one it was. Any deliberate answer is an edit here, because the row's
    // stored state and its seed disagree.
    historySyncTouched ||
    modelJudgeTouched ||
    // TOUCHED, for the reason the two above are: a stale grant seeds 'revoked',
    // so declining it in place moves no comparison here and Save would stay
    // disabled with the badge undismissable.
    webChatTouched ||
    webChatAccountTouched;

  // An unsaved answer is lost on a reload or a navigation away, so the browser
  // asks first while there is one.
  useEffect(() => {
    if (!dirty) return undefined;
    const ask = (event: BeforeUnloadEvent): void => {
      event.preventDefault();
    };
    window.addEventListener('beforeunload', ask);
    return () => {
      window.removeEventListener('beforeunload', ask);
    };
  }, [dirty]);

  return (
    // No width of its own: the host decides how wide the settings column is. A
    // cap here could never make the form NARROWER than a host that already
    // bounds it — a block flex root resolves `width: auto` against its parent,
    // so its own `max-width` only binds when the host is WIDER. What it does
    // then is pin the form at its own number while siblings outside this
    // element follow the host. That is not theoretical: with both declaring a
    // width and only the page retuned, the form stays put while the panel below
    // it does not, which is the divergence this view's own page was fixed for.
    <div className="flex flex-col gap-7">
      {unrecognized !== undefined && (
        <p className="text-xs text-text-3" data-slot="managed-unrecognized">
          {unrecognized}
        </p>
      )}
      <SettingsSection id="connection">
        <SettingGroup title={CONNECTION_SECTION_LABEL}>
          <ConnectionRow
            settings={settings}
            credentialState={credentialState}
            managedLabel={
              lockOn('runMode') ?? (connectionHeld === true ? managedByLabel(managed) : undefined)
            }
            attachmentMode={attachmentMode}
            machineOnly={machineOnly}
            onAttach={onAttach}
            onDetach={onDetach}
            busy={busy}
          />
        </SettingGroup>
      </SettingsSection>

      <SettingsSection id="enforcement">
        <SettingGroup title={HANDLING_SECTION_LABEL}>
          <div className="flex items-start gap-3 px-4 py-3" data-slot="enforcement-pointer">
            <span className="flex-1 text-xs text-text-3">{HANDLING_SECTION_DESCRIPTION}</span>
            <a
              href={detectionsHref}
              className="shrink-0 text-xs font-medium text-primary hover:underline"
            >
              {HANDLING_SECTION_LINK_LABEL}
            </a>
          </div>
          <SettingRow
            label={REDACT_FALLBACK_SECTION_LABEL}
            description={REDACT_FALLBACK_SECTION_DESCRIPTION}
            name="redactFallback"
            choices={REDACT_FALLBACK_CHOICES}
            value={redactFallback}
            onChange={setRedactFallback}
            managed={lockOn('redactFallback')}
          />
        </SettingGroup>
      </SettingsSection>

      <SettingsSection id="data-access">
        <SettingGroup title="Data access">
          <SettingRow
            label={HISTORICAL_SECTION_LABEL}
            description={HISTORICAL_SECTION_DESCRIPTION}
            name="historicalAccess"
            choices={HISTORICAL_CHOICES}
            value={historicalAccess}
            onChange={setHistoricalAccess}
            managed={lockOn('historicalAccess')}
          />
          <SettingRow
            label={MODEL_JUDGE_SECTION_LABEL}
            // The one-line summary. The FULL disclosure is below, in the expanded
            // body — it must stay complete (every field that crosses the wire is
            // named in it, and a test drives that against the payload schema), so
            // it is placed where it does not crowd the page rather than trimmed.
            description="Whether the setup scan may send findings to the model API."
            name="modelJudgeConsent"
            choices={MODEL_JUDGE_CHOICES}
            value={modelJudge}
            onChange={answerModelJudge}
            managed={lockOn('modelJudgeConsent')}
            notice={
              <p className="mb-3 text-xs text-text-3" data-slot="model-judge-disclosure">
                {MODEL_JUDGE_SECTION_DESCRIPTION}
              </p>
            }
          />
          {isAttached(settings) && (
            <SettingRow
              label={HISTORY_SYNC_SECTION_LABEL}
              description={
                historyScoped ? HISTORY_SYNC_ROW_DESCRIPTION_SCOPED : HISTORY_SYNC_ROW_DESCRIPTION
              }
              name="historySyncConsent"
              choices={historyScoped ? HISTORY_SYNC_CHOICES_SCOPED : HISTORY_SYNC_CHOICES}
              value={historySync}
              onChange={answerHistorySync}
              alert={historySyncStale ? HISTORY_SYNC_STALE_BADGE : undefined}
              defaultOpen={historySyncStale}
              notice={
                <>
                  {historySyncStale && (
                    <p
                      className="mb-3 text-xs text-sev-high-ink"
                      data-slot="history-sync-stale-notice"
                    >
                      {historySyncStaleNotice(
                        historySyncChangesSince(
                          settings.historySyncConsent?.payloadVersion ?? 0,
                          historyScoped ? 'scoped' : 'machine',
                        ),
                        historyScoped,
                      )}
                    </p>
                  )}
                  <p className="mb-3 text-xs text-text-3" data-slot="history-sync-disclosure">
                    {historyScoped
                      ? HISTORY_SYNC_SECTION_DESCRIPTION_SCOPED
                      : HISTORY_SYNC_SECTION_DESCRIPTION}
                  </p>
                </>
              }
            />
          )}
        </SettingGroup>
      </SettingsSection>

      <SettingsSection id="web-chat">
        <SettingGroup title="Browser extension">
          <SettingRow
            label={WEB_CHAT_SECTION_LABEL}
            // The one-line summary; the FULL disclosure is in the expanded body
            // below, where it does not crowd the page.
            description="Whether the browser extension may record what it sees on a web chat."
            name="webChatCaptureConsent"
            choices={WEB_CHAT_CHOICES}
            value={webChat}
            onChange={answerWebChat}
            // NO `managed` prop, and that is a decision rather than an omission.
            // An administrator pinning a consent key materialises a GRANT on the
            // user's behalf when the pinned value is true, so making this lockable
            // would let an organization consent to recording a person's web chats
            // for them. This key is deliberately outside ManagedSettingKey.
            alert={
              webChatStale
                ? WEB_CHAT_STALE_BADGE
                : webChatInert
                  ? WEB_CHAT_WITHHELD_BADGES[webChatWithheld]
                  : undefined
            }
            defaultOpen={webChatStale || webChatInert}
            notice={
              <>
                {webChatWithheld !== undefined && (
                  <p className="mb-3 text-xs text-text-2" data-slot="web-chat-withheld-notice">
                    {WEB_CHAT_WITHHELD_NOTICES[webChatWithheld]}
                  </p>
                )}
                {webChatStale && (
                  <p className="mb-3 text-xs text-sev-high-ink" data-slot="web-chat-stale-notice">
                    {WEB_CHAT_STALE_NOTICE}
                  </p>
                )}
                <p className="mb-3 text-xs text-text-3" data-slot="web-chat-disclosure">
                  {WEB_CHAT_SECTION_DESCRIPTION}
                </p>
              </>
            }
          />
          {showWebChatAccount && (
            <SettingRow
              label={WEB_CHAT_ACCOUNT_SECTION_LABEL}
              description="Whether the browser extension may record which claude.ai account each chat is in."
              name="webChatAccountConsent"
              choices={WEB_CHAT_ACCOUNT_CHOICES}
              value={webChatAccount}
              onChange={answerWebChatAccount}
              // NO `managed` prop, for the reason the capture row gives: a pinned
              // grant would be an organization consenting for the person.
              notice={
                <p className="mb-3 text-xs text-text-3" data-slot="web-chat-account-disclosure">
                  {WEB_CHAT_ACCOUNT_SECTION_DESCRIPTION}
                </p>
              }
            />
          )}
        </SettingGroup>
      </SettingsSection>

      <SettingsSection id="vault">
        <SettingGroup title="Vault">
          <SettingRow
            label={VAULT_SECTION_LABEL}
            description={VAULT_SECTION_DESCRIPTION}
            name="vaultConsent"
            choices={VAULT_CHOICES}
            value={vaultConsent}
            onChange={setVaultConsent}
            managed={lockOn('vaultConsent')}
            alert={vaultConsentStale(settings.vaultConsent) ? VAULT_STALE_BADGE : undefined}
            defaultOpen={vaultConsentStale(settings.vaultConsent)}
            notice={
              vaultConsentStale(settings.vaultConsent) ? (
                <p className="mb-3 text-xs text-sev-high-ink" data-slot="vault-stale-notice">
                  {VAULT_STALE_NOTICE}
                </p>
              ) : null
            }
          />
          <SettingRow
            label={INLINE_REVEAL_SECTION_LABEL}
            description={INLINE_REVEAL_SECTION_DESCRIPTION}
            name="vaultInlineReveal"
            choices={INLINE_REVEAL_CHOICES}
            value={inlineReveal}
            onChange={setInlineReveal}
            managed={lockOn('vaultInlineReveal')}
          />
        </SettingGroup>
      </SettingsSection>

      <SettingsSection id="storage">
        <SettingGroup title="Storage">
          <SettingRow
            label={BODY_EXPIRY_LABEL}
            description={BODY_EXPIRY_DESCRIPTION}
            name="bodyRetention"
            choices={BODY_EXPIRY_CHOICES}
            value={bodyExpiry}
            onChange={setBodyExpiry}
            managed={lockOn('bodyRetention')}
          >
            {/* The horizon sits inside the row rather than beside it, and only
              once expiry is on: a day count offered next to "Keep everything"
              is a control with no effect, which reads as broken. */}
            {bodyExpiry === 'on' && (
              <div className="mt-3 flex items-center gap-2" data-slot="retain-days">
                <label htmlFor="retainDays" className="text-xs text-text-2">
                  Keep bodies for
                </label>
                <input
                  id="retainDays"
                  name="retainDays"
                  type="number"
                  inputMode="numeric"
                  min={RETAIN_DAYS_MIN}
                  max={RETAIN_DAYS_MAX}
                  value={retainDaysText}
                  disabled={lockOn('bodyRetention') !== undefined}
                  onChange={(e) => {
                    setRetainDaysText(e.target.value);
                  }}
                  className="w-20 rounded-md border border-border bg-surface px-2 py-1 text-sm text-text disabled:opacity-50"
                  aria-invalid={!retainDaysValid}
                  aria-describedby={retainDaysValid ? undefined : 'retainDays-error'}
                />
                <span className="text-xs text-text-2">days</span>
                {!retainDaysValid && (
                  <span id="retainDays-error" className="text-xs text-sev-critical-ink">
                    {RETAIN_DAYS_ERROR}
                  </span>
                )}
              </div>
            )}
          </SettingRow>
        </SettingGroup>
      </SettingsSection>

      {/* While an answer is unsaved, the bar follows the user to every section,
          so leaving the section it was changed in never hides it. */}
      <SettingsSection id={dirty ? ALL_SECTIONS : FORM_SECTIONS}>
        <div className="flex items-center gap-3" data-slot="settings-save-bar">
          <Button
            variant="solid"
            tone="primary"
            size="sm"
            disabled={!dirty || busy === true || (bodyExpiry === 'on' && !retainDaysValid)}
            onClick={() => {
              onSave({
                historicalAccess,
                redactFallback,
                // Just the answers — the server stamps the acknowledgement times
                // and the versions the grants are recorded against.
                // Same three answers as the history-sync row, and for the same
                // reason. Left as an unconditional boolean this deletes the grant
                // fleet-wide on everyone's next unrelated save the moment
                // MODEL_JUDGE_PAYLOAD_VERSION is bumped — and today it rewrites
                // acknowledgedAt on edits that had nothing to do with it.
                modelJudgeConsent: modelJudgeTouched
                  ? modelJudge === 'granted'
                    ? 'granted'
                    : 'revoked'
                  : 'unchanged',
                // UNTOUCHED means unchanged, not 'no'. The stale case is why: this
                // form submits every field on every save, so asserting a boolean
                // here made an unrelated edit either re-consent to a widened
                // payload or delete the grant and the paused badge explaining it.
                historySyncConsent: historySyncTouched
                  ? historySync === 'granted'
                    ? 'granted'
                    : 'revoked'
                  : 'unchanged',
                vaultConsent,
                // UNTOUCHED means unchanged, not 'no' — the same rule the two
                // rows above follow. A boolean here would re-stamp this grant's
                // acknowledgedAt on every unrelated save, and delete it outright
                // on everyone's next save once its consent version is bumped.
                webChatCaptureConsent: webChatTouched
                  ? webChat === 'granted'
                    ? 'granted'
                    : 'revoked'
                  : 'unchanged',
                webChatAccountConsent: webChatAccountTouched
                  ? webChatAccount === 'granted'
                    ? 'granted'
                    : 'revoked'
                  : 'unchanged',
                vaultInlineReveal: inlineReveal,
                // The horizon is only sent as a number once it parses as one. An
                // invalid field cannot reach here anyway — Save is disabled while
                // it is — but falling back to the SAVED value rather than to a
                // constant means a malformed entry can never quietly rewrite a
                // horizon the user already chose.
                bodyRetention: {
                  enabled: bodyExpiry === 'on',
                  retainDays: retainDaysValid ? retainDays : settings.bodyRetention.retainDays,
                },
              });
            }}
          >
            {busy ? 'Saving…' : 'Save changes'}
          </Button>
          {dirty && busy !== true && (
            <span className="text-xs text-sev-medium-ink" data-slot="settings-unsaved">
              Unsaved changes
            </span>
          )}
          {saved && !dirty && <span className="text-xs text-ok-ink">Saved.</span>}
          {error && <span className="text-xs text-sev-critical-ink">{error}</span>}
        </div>
      </SettingsSection>
    </div>
  );
}

// ─── Connection ──────────────────────────────────────────────────────────────

export const CONNECTION_SECTION_LABEL = 'Connection';
export const CONNECTION_STANDALONE_LABEL = 'Standalone';
export const CONNECTION_ATTACHED_LABEL = 'Attached';

export const CONNECTION_STANDALONE_DESCRIPTION =
  'Everything stays on this machine: detection, policy and history all run against the local ' +
  'store under ~/.aka. Nothing is sent anywhere.';

// Describes the RECORDED STATE, not a live exchange — and the distinction is
// the whole point of this string.
//
// It read "…which supplies policy and receives activity", which claimed a live
// exchange this string cannot know about. The reason has narrowed but not gone:
// `attachToControlPlane` now DOES dial once, to verify the key before it writes
// anything — but that is a check at attach time, not a status. What this string
// renders from is still `ControlPlaneConnection`, which carries no status or
// handshake, read through `isAttached`, a pure local predicate over two stored
// fields. A successful attach an hour ago says nothing about now, so this copy
// must still not claim there is anything on the other end.
export const CONNECTION_ATTACHED_DESCRIPTION =
  'This machine is registered against your organization’s deployment. Detection, policy and ' +
  'history still run against the local store under ~/.aka.';

// Rendered under an attached connection, because an attached machine is one that
// SENDS and the user is owed that in plain words on the surface that records it.
//
// This said the opposite until attached mode shipped — "this build carries no
// control-plane transport, so nothing is sent to that deployment" — which was
// true when written and became a falsehood on a consent surface the moment the
// transport landed. It renders on `attached &&` with no capability check, so
// nothing about the build could ever have corrected it.
//
// What it must NOT do is describe a live exchange it cannot observe. THIS page
// reads the local store, so it knows a registration is recorded and knows
// nothing about whether the other end answered. The copy is scoped to exactly
// that.
//
// An attached machine has three senders — the plugin, `aka scan`, and a scan
// started from this dashboard's own Scan page — and this notice names the two
// this surface can speak for: what the plugin sends, and what a scan run here
// sends. Naming only the plugin would leave a user reading this surface
// believing a scan they run here stays on the machine.
//
// What every attached machine sends whenever a session starts, the policy pull and
// the device report and, where a scan is available, the check for device
// commands, is said in the one sentence the terminal command and the README use.
// Each surface's own tests pin that text; nothing compares the surfaces with each
// other, so a change to the sentence is made in all of them.
/** A list inside a notice: a lead-in, then items that may each hold a short list of their own. */
export interface NoticeList {
  lead: string;
  items: readonly (string | { text: string; items: readonly string[] })[];
  after?: string;
}

/** One titled part of a forwarding notice: short paragraphs, or a list. */
export interface NoticePart {
  title: string;
  blocks: readonly (string | NoticeList)[];
}

/** A notice's parts as one text, in reading order, without their titles. */
export function noticeText(parts: readonly NoticePart[]): string {
  return parts
    .flatMap((part) =>
      part.blocks.flatMap((block) =>
        typeof block === 'string'
          ? [block]
          : [
              block.lead,
              ...block.items.flatMap((item) =>
                typeof item === 'string' ? [item] : [item.text, ...item.items],
              ),
              ...(block.after === undefined ? [] : [block.after]),
            ],
      ),
    )
    .join(' ');
}

// What every attached machine sends whenever a session starts, in the words the
// terminal command and the README use.
const SESSION_START_PART: NoticePart = {
  title: 'Whenever a session starts',
  blocks: [
    'Whenever a session starts anywhere on this machine, in a repository or not (a browser chat ' +
      "included), the machine pulls that deployment's policy (at most every 15 minutes) and " +
      'sends it a device report (at most hourly): a device identifier, host name, versions, ' +
      'detection packs, policy counts, finding counts and dates for everything recorded on the ' +
      'machine, and, when the machine is attached as a personal device, the fact that it is one.',
    'Where a scan is available (the coding-agent plugins, not a browser chat), the same session ' +
      'start also checks it for device commands.',
  ],
};

export const CONNECTION_FORWARDING_PARTS: readonly NoticePart[] = [
  {
    title: 'What is sent',
    blocks: [
      'While this machine is attached, the plugin forwards the activity that deployment is ' +
        'entitled to see.',
    ],
  },
  SESSION_START_PART,
  {
    title: 'Scans from this dashboard',
    blocks: [
      'A scan you run from the Scan page also sends the Data Shares register it records: ' +
        'destinations and call sites, never source text.',
    ],
  },
  {
    title: 'Good to know',
    blocks: [
      'This page reads only your local store, so it cannot report what the deployment received. ' +
        'Detach to stop sending.',
    ],
  },
];
export const CONNECTION_FORWARDING_NOTICE = noticeText(CONNECTION_FORWARDING_PARTS);

// The same notice for a SCOPED attachment, where the machine-wide one would
// claim more than is sent. Every clause is a sender a scoped machine still has
// or a line it does not cross:
//
//   - the plugin forwards activity only from repositories you enroll, from
//     accounts you enroll (their Claude Code sessions and new Codex sessions
//     from any folder and, from the browser extension, their claude.ai replies)
//     and from the Claude Code and Codex sessions of a work subscription the
//     device recognises (the forward paths decide by that scope before they
//     send), and the notice names the command that stops the last, which leaves
//     what is enrolled by hand. A Claude Code session's organization is read
//     from its own log, which names none until the first reply, so those
//     sessions send from the first reply on;
//   - the work-subscription check reads the login file, the environment
//     variables and the session's own log, and, for Claude Code, its settings
//     files, and the notice names each. It says the check sends none of it, not
//     that the device sends none of what it reads: the session log is also read
//     to record the token usage and tool calls a recognised session forwards;
//   - the policy pull, the device report and the check for device commands are
//     made whenever a session starts anywhere on the machine, in a repository
//     or not, a browser chat included, with no scope verdict, by design, so they
//     are named rather than hidden behind "only". They are said in the terms the
//     terminal command and the README use for them, one sentence for all three:
//     the report's finding counts and dates are for everything recorded on the
//     machine, the report also says that the machine is a personal device, and
//     the command check is made only where a scan is available (the
//     coding-agent plugins, not a browser chat);
//   - the Scan page sends the register only for an enrolled repository;
//   - a build that predates scoped attachments, re-attaching, writes a
//     machine-wide credential, and a user reading this is the one who would run
//     it.
export const CONNECTION_FORWARDING_PARTS_SCOPED: readonly NoticePart[] = [
  {
    title: 'What is sent',
    blocks: [
      {
        lead: 'While this machine is attached as a personal device, the plugin forwards activity only',
        items: [
          'from repositories you enroll with `aka enroll`;',
          {
            text: 'from accounts you enroll with `aka enroll --account`,',
            items: [
              'whose Claude Code sessions send everything they record from the first reply on, ' +
                "from any folder, with that folder's project and branch names,",
              'whose new Codex sessions send everything they record, from any folder, with that ' +
                "folder's project and branch names, and",
              'whose claude.ai chats, where web chat capture is granted, send their replies, with ' +
                'their tool calls and token usage;',
            ],
          },
          'from Claude Code sessions signed in to a work subscription (a Claude Team or ' +
            'Enterprise plan) under the same email as your AKA account, which send everything ' +
            "they record from the first reply on, from any folder, with that folder's project " +
            'and branch names;',
          'and from new Codex sessions signed in with ChatGPT to a work subscription (a ChatGPT ' +
            'Business, Team, Enterprise or Edu plan) under the same email, which send everything ' +
            "they record, from any folder, with that folder's project and branch names.",
        ],
        after: 'Activity anywhere else stays on this machine.',
      },
    ],
  },
  {
    title: 'How a work subscription is recognised',
    blocks: [
      "The device checks a work subscription from Claude Code's own login file, its settings " +
        "files (the project's own included), the environment variables that choose the account " +
        "or provider, and the session's own log, and the check sends none of it (no email, plan, " +
        "organization id, setting or variable); for Codex it reads Codex's own login file, the " +
        "environment variables that choose its account or provider, and the session's own log, " +
        'and sends none of it either.',
      'Run `aka unenroll --work-subscriptions` to send only from what you enroll.',
    ],
  },
  SESSION_START_PART,
  {
    title: 'Scans from this dashboard',
    blocks: [
      'A scan you run from the Scan page sends the Data Shares register only for an enrolled ' +
        'repository: destinations and call sites, never source text.',
    ],
  },
  {
    title: 'Good to know',
    blocks: [
      'Re-attaching with a version of AKA older than this one would make the attachment ' +
        'machine-wide. This page reads only your local store, so it cannot report what the ' +
        'deployment received. Detach to stop sending.',
    ],
  },
];
export const CONNECTION_FORWARDING_NOTICE_SCOPED = noticeText(CONNECTION_FORWARDING_PARTS_SCOPED);

/** A forwarding notice as short titled parts, each a paragraph or a list. */
function ForwardingNotice({ parts }: { parts: readonly NoticePart[] }) {
  return (
    <div className="gap-8 lg:columns-2" data-slot="connection-forwarding">
      {parts.map((part) => (
        <section
          key={part.title}
          className="mb-4 break-inside-avoid"
          data-slot="connection-forwarding-part"
        >
          <h4 className="text-xs font-semibold text-text">{part.title}</h4>
          {part.blocks.map((block) =>
            typeof block === 'string' ? (
              <p key={block} className="mt-1 text-xs leading-relaxed text-text-2">
                {block}
              </p>
            ) : (
              <div key={block.lead} className="mt-1 text-xs leading-relaxed text-text-2">
                <p>{block.lead}</p>
                <ul className="mt-1 list-disc space-y-1 pl-5">
                  {block.items.map((item) =>
                    typeof item === 'string' ? (
                      <li key={item}>{item}</li>
                    ) : (
                      <li key={item.text}>
                        {item.text}
                        <ul className="mt-1 list-[circle] space-y-1 pl-5">
                          {item.items.map((sub) => (
                            <li key={sub}>{sub}</li>
                          ))}
                        </ul>
                      </li>
                    ),
                  )}
                </ul>
                {block.after !== undefined && <p className="mt-1">{block.after}</p>}
              </div>
            ),
          )}
        </section>
      ))}
    </div>
  );
}

// The mode line under an attached connection's name.
export const CONNECTION_MODE_SCOPED =
  'Scoped: a personal device. Activity is sent only from repositories and accounts you enroll ' +
  'with `aka enroll`, and from Claude Code and Codex sessions signed in to a work subscription ' +
  'under the same email as your AKA account.';
export const CONNECTION_MODE_MACHINE =
  'Machine-wide: an organization device. Activity from anywhere on this machine is sent.';

export const ATTACH_MODE_LABEL = 'What kind of device is this?';

// The attach form's one question beyond the endpoint and key, in the vocabulary
// the credential records. Asked as a device kind rather than a mode name,
// because that is the fact the user knows; the description says what each
// answer sends.
export const ATTACH_MODE_CHOICES: Choice<AttachmentMode>[] = [
  {
    value: 'scoped',
    label: 'Personal device',
    description:
      'Activity is sent only from repositories and accounts you enroll with `aka enroll`, and from ' +
      'Claude Code and Codex sessions signed in to a work subscription (Claude Team or ' +
      'Enterprise, ChatGPT Business, Team, Enterprise or Edu) under the same email as your AKA ' +
      "account, from any folder, with that folder's project and branch names; activity anywhere " +
      "else stays on this machine. The device checks a work subscription from Claude Code's own " +
      "login file, its settings files (the project's own included), the environment variables " +
      "that choose the account or provider, and the session's own log, and the check sends none " +
      "of it (no email, plan, organization id, setting or variable); for Codex it reads Codex's " +
      'own login file, the environment variables that choose its account or provider, and the ' +
      "session's own log, and sends none of it either. To send " +
      'only from what you enroll, run `aka unenroll --work-subscriptions` after attaching. ' +
      'Whenever a session starts ' +
      'anywhere on this machine, in a repository or not (a browser chat included), the ' +
      "machine pulls your organization's " +
      'policy (at most every 15 minutes) and sends it a device report (at most hourly): a ' +
      'device identifier, host name, versions, detection packs, policy counts, finding counts ' +
      'and dates for everything recorded on the machine, and, when the machine is attached as ' +
      'a personal device, the fact that it is one. Where a scan is available (the coding-agent ' +
      'plugins, not a browser chat), the same session start also checks it for device commands.',
  },
  {
    value: 'machine',
    label: 'Organization device',
    description: 'Activity from anywhere on this machine is sent to the deployment.',
  },
];

// In place of the choice, on a machine whose connection an administrator
// governs: a scoped pick is refused and any other attach is machine-wide, so
// offering a pick would be a control with no effect.
export const ATTACH_MODE_MANAGED_NOTICE =
  'Your organization manages this machine’s connection, so it attaches as an organization ' +
  'device: activity from anywhere on it is sent. A personal-device attach is refused here.';

// Shown where attaching is offered but the surface supplies no attach handler.
//
// Reworded away from "this build has no control-plane transport": that stopped
// being the reason. The transport exists, and both the CLI and the web dashboard
// use it — what this notice describes is a HOST that wired no `onAttach`, which
// is a property of the embedding surface rather than of the build.
export const CONNECTION_UNAVAILABLE_NOTICE =
  'This view cannot change the connection. Attach from the AKA dashboard, or with `aka attach` in ' +
  'a terminal.';

// ─── When the stored connection is not a working one ─────────────────────────
//
// `runMode: 'attached'` is half an attachment. The other half is a usable
// credential file, and a machine that has lost one sends and receives nothing
// while every stored field still says "Attached" — the state `canAttach` above
// exists to stop a user creating, and which they can still arrive at by other
// routes: a hand-edited settings.json, an administrator repointing the endpoint
// through a managed overlay, a restored home directory.
//
// WHY THIS IS HONEST TO SHOW when a handshake would not be. Every other caution
// in this section is about not claiming knowledge of the far end — see
// CONNECTION_ATTACHED_DESCRIPTION, which deliberately says nothing about
// whether the deployment is reachable. This is a different kind of fact: the
// credential is a file on THIS disk, read locally, and "there is no usable key
// here" is something the page can see for itself. It reports the local half and
// still says nothing about the remote one.
//
// The badge follows VAULT_STALE_BADGE's precedent: the row's stored answer and
// what is actually happening disagree, so the badge has to carry the
// contradiction rather than repeat the stored answer as if it were the outcome.
export const CONNECTION_INACTIVE_BADGE = 'Not connected';

export const CONNECTION_CREDENTIAL_MISSING_NOTICE =
  'This machine is registered, but there is no access key stored on it — so nothing is being ' +
  'sent or received. Attach it again to restore the connection.';

// ONE message for four reasons (`untrusted-file`, `unreadable`, `malformed`,
// `unsafe-endpoint`). A user cannot act differently on any of them — the fix is
// to attach again in every case — and naming the distinction would describe our
// parser rather than their machine.
export const CONNECTION_CREDENTIAL_UNUSABLE_NOTICE =
  'This machine is registered, but the access key stored on it cannot be used — so nothing is ' +
  'being sent or received. Attach it again to replace it.';

/**
 * The mismatch notice, which has to name both endpoints.
 *
 * The only unusable reason a user can act on in two directions: re-attach
 * against the endpoint the settings now name, or put the old endpoint back.
 * Neither instruction can be written without saying which endpoint is which, so
 * this is a function where its neighbours are constants.
 */
export function connectionEndpointMismatchNotice(
  credentialEndpoint: string,
  settingsEndpoint: string,
): string {
  return (
    `This machine is set to ${settingsEndpoint}, but the access key stored on it was issued for ` +
    `${credentialEndpoint} — so nothing is being sent or received. Attach it again to ` +
    `${settingsEndpoint}, or point it back at ${credentialEndpoint}.`
  );
}

/** The notice for a state, or null when there is nothing wrong to report. */
function credentialNotice(state: CredentialState | undefined): string | null {
  if (state === undefined || state.usable) return null;
  if (state.reason === 'absent') return CONNECTION_CREDENTIAL_MISSING_NOTICE;
  if (state.reason === 'endpoint-mismatch') {
    return connectionEndpointMismatchNotice(state.credentialEndpoint, state.settingsEndpoint);
  }
  return CONNECTION_CREDENTIAL_UNUSABLE_NOTICE;
}

export const DETACH_LABEL = 'Detach';

export const DETACH_EXPLANATION =
  'Detaching clears the connection and returns this machine to standalone. Findings and history ' +
  'already in the local store stay where they are.';

// Attached on a surface with no detach handler. The explanation above describes
// a button, so showing it without one reads as a rendering fault rather than as
// the deliberate absence it is.
export const DETACH_UNAVAILABLE_NOTICE =
  'This machine is registered, and this build offers no way to detach it here.';
export const ATTACH_LABEL = 'Attach';

/**
 * Both halves of an attachment, or neither.
 *
 * Named and exported rather than left inline in the button's `disabled`, because
 * it is the rule this whole surface exists to enforce: an attach with an
 * endpoint and no key writes a descriptor with no credential, which every later
 * surface reads as attached-and-broken — `aka status` says "attached — no usable
 * credential" and forwarding silently does nothing. Inline in JSX it was a
 * condition no test in this package could reach.
 *
 * Trimmed, so whitespace does not enable the button and then fail the action.
 */
export function canAttach(endpoint: string, accessKey: string): boolean {
  return endpoint.trim() !== '' && accessKey.trim() !== '';
}

/**
 * Hand an attach off, clearing the key first.
 *
 * THE ORDER IS THE POINT, and it is why this is a named function rather than an
 * inline handler. The attach is async and this component stays mounted across
 * it, so clearing after it resolves would leave the secret in a live input — and
 * in React DevTools state — for the whole round trip, including the failure case
 * where the form stays on screen. Inline in JSX that ordering was a property no
 * test in this package could reach; here it is one call away.
 *
 * `clearKey` rather than a setter, so the caller owns the state and this stays a
 * plain function the suite can drive with two spies.
 *
 * The mode is passed only when the form carries one, as a fourth argument. A
 * form with nothing to choose (`machineOnly`) passes three, and the host's own
 * server-side read decides.
 */
export function submitAttach(
  values: { endpoint: string; label: string; accessKey: string; mode?: AttachmentMode | undefined },
  clearKey: () => void,
  onAttach: (endpoint: string, label: string, accessKey: string, mode?: AttachmentMode) => void,
): void {
  const key = values.accessKey.trim();
  clearKey();
  if (values.mode === undefined) onAttach(values.endpoint.trim(), values.label.trim(), key);
  else onAttach(values.endpoint.trim(), values.label.trim(), key, values.mode);
}

/**
 * The mode an attach from the form would carry, or null while the user still
 * has a choice to make.
 *
 * The user's pick wins. With none, the only default is the mode a usable
 * credential already has (`attachmentMode`), and only when the endpoint typed is
 * the one the settings name (`settingsEndpoint`), compared as the action
 * compares it, exactly, after the trim the action applies. Anything else has no
 * default: a first attach to a deployment is a decision about the device, and a
 * pre-ticked answer would make it for the user.
 */
export function attachFormMode(
  chosen: AttachmentMode | null,
  typedEndpoint: string,
  settingsEndpoint: string | undefined,
  attachmentMode: AttachmentMode | undefined,
): AttachmentMode | null {
  if (chosen !== null) return chosen;
  if (attachmentMode === undefined || settingsEndpoint === undefined) return null;
  return typedEndpoint.trim() === settingsEndpoint ? attachmentMode : null;
}

/**
 * The kind is named on screen because it is the one attach failure a user cannot
 * diagnose from the outside: an `ingest` key authenticates and then fails the
 * policy read, which looks exactly like a bad key.
 */
export const ATTACH_KEY_HINT =
  'Create a plugin key in your deployment and paste it here. It is stored on this machine only, in ~/.aka/settings.';

// The detach that MDM takes away. A machine an administrator attached is not
// one the user may leave, and saying which organization decided that is the
// difference between a policy and a broken button.
export const DETACH_MANAGED_NOTICE =
  'Your organization set this connection, so this machine cannot be detached here.';

function ConnectionRow({
  settings,
  credentialState,
  managedLabel,
  attachmentMode,
  machineOnly,
  onAttach,
  onDetach,
  busy,
}: {
  settings: WorkspaceSettings;
  credentialState?: CredentialState | undefined;
  managedLabel?: string | undefined;
  attachmentMode?: AttachmentMode | undefined;
  machineOnly?: boolean | undefined;
  onAttach?:
    | ((endpoint: string, label: string, accessKey: string, mode?: AttachmentMode) => void)
    | undefined;
  onDetach?: (() => void) | undefined;
  busy?: boolean | undefined;
}) {
  const [endpoint, setEndpoint] = useState('');
  const [label, setLabel] = useState('');
  // Held in component state like the other two, and cleared the moment the
  // attach is handed off below.
  const [accessKey, setAccessKey] = useState('');
  // The device kind the user picked, or null until they pick one.
  const [mode, setMode] = useState<AttachmentMode | null>(null);
  const attached = isAttached(settings);
  // A pick belongs to one decision to attach. The in-page Detach clears it, but a
  // machine detached from outside this page re-renders it standalone in place,
  // and the old pick would come back pre-ticked: the form's only default is a
  // mode kept for the endpoint the settings name. So it goes whenever the
  // machine stops being attached, by whichever route. Adjusted during render
  // rather than in an effect, so the stale pick is never painted.
  const [wasAttached, setWasAttached] = useState(attached);
  if (attached !== wasAttached) {
    setWasAttached(attached);
    if (!attached) setMode(null);
  }
  const locked = managedLabel !== undefined;
  const holdsMachineWide = machineOnly === true;
  // What an attach from the form would carry; null while there is a choice left.
  const selected = attachFormMode(mode, endpoint, settings.controlPlane?.endpoint, attachmentMode);
  // Only meaningful for an attached machine: a standalone one is not missing a
  // credential, it is not supposed to have one, and reporting absence there
  // would turn the ordinary state into a fault.
  const notice = attached ? credentialNotice(credentialState) : null;

  return (
    <div className="px-4 py-3" data-slot="connection-row">
      <div className="flex items-start gap-3">
        <span className="flex-1">
          <span className="block text-sm font-medium text-text">Run mode</span>
          <span className="mt-0.5 block text-xs text-text-3">
            {attached ? CONNECTION_ATTACHED_DESCRIPTION : CONNECTION_STANDALONE_DESCRIPTION}
          </span>
          {attached && settings.controlPlane && (
            <span className="mt-1 block text-xs text-text-2" data-slot="control-plane-name">
              {controlPlaneName(settings.controlPlane)}
            </span>
          )}
          {/* Only when the host reported a mode: an unreported one is not a
              machine-wide one, and the row says nothing rather than guess. */}
          {attached && attachmentMode !== undefined && (
            <span className="mt-1 block text-xs text-text-2" data-slot="connection-mode">
              {attachmentMode === 'scoped' ? CONNECTION_MODE_SCOPED : CONNECTION_MODE_MACHINE}
            </span>
          )}
        </span>
        <span
          className={cn(
            'shrink-0 rounded-full px-2 py-0.5 text-xs font-medium',
            notice !== null
              ? 'bg-sev-high-fill text-sev-high-ink'
              : attached
                ? 'bg-teal-fill text-teal-ink'
                : 'bg-surface-2 text-text-3',
          )}
          data-slot="run-mode-badge"
        >
          {notice !== null
            ? CONNECTION_INACTIVE_BADGE
            : attached
              ? CONNECTION_ATTACHED_LABEL
              : CONNECTION_STANDALONE_LABEL}
          {locked && ' · locked'}
        </span>
      </div>

      {notice !== null && (
        <p className="mt-3 text-xs text-sev-high-ink" data-slot="connection-credential-notice">
          {notice}
        </p>
      )}

      {/* The scoped notice only for a reported scoped mode; otherwise the
          machine-wide one, which never claims less is sent than is. */}
      {attached && (
        <div className="mt-4 grid gap-6 border-t border-hairline pt-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,28rem)]">
          <ForwardingNotice
            parts={
              attachmentMode === 'scoped'
                ? CONNECTION_FORWARDING_PARTS_SCOPED
                : CONNECTION_FORWARDING_PARTS
            }
          />
          <div className="xl:sticky xl:top-6 xl:self-start">
            <ForwardingFlowDiagram mode={attachmentMode === 'scoped' ? 'scoped' : 'machine'} />
          </div>
        </div>
      )}

      {locked ? (
        <p className="mt-3 text-xs text-text-3" data-slot="connection-managed-notice">
          {managedLabel}. {attached ? DETACH_MANAGED_NOTICE : ''}
        </p>
      ) : attached && onDetach ? (
        <div className="mt-3">
          <Button
            variant="outline"
            tone="danger"
            size="sm"
            disabled={busy}
            onClick={() => {
              // Clear what was typed BEFORE detaching. The attach form is the
              // same component instance and keeps its own state, so without
              // this the endpoint of the deployment just left reappears
              // pre-filled in the form offering to join a new one.
              //
              // The key is cleared for a stronger reason than a stale form: a
              // key typed and never submitted — the user changed their mind, or
              // a concurrent `aka attach` flipped this view to attached under
              // them — would otherwise sit in component state across the whole
              // detached period and reappear pre-filled afterwards.
              //
              // The device kind goes too: the next attach is a new decision.
              setEndpoint('');
              setLabel('');
              setAccessKey('');
              setMode(null);
              onDetach();
            }}
            data-slot="detach-button"
          >
            {DETACH_LABEL}
          </Button>
          <p className="mt-2 text-xs text-text-3">{DETACH_EXPLANATION}</p>
        </div>
      ) : attached ? (
        // Attached, but this surface supplies no way to leave. Say so rather
        // than rendering the explanation for a button that is not there.
        <p className="mt-3 text-xs text-text-3" data-slot="detach-unavailable">
          {DETACH_UNAVAILABLE_NOTICE}
        </p>
      ) : onAttach ? (
        // A grid rather than nested flex rows: the endpoint and name share a row
        // on wide screens, and everything below spans both columns. Flat, so the
        // two fields that were here before keep their place in the tree.
        <div className="mt-3 grid gap-2 sm:grid-cols-2" data-slot="attach-form">
          <Input
            value={endpoint}
            placeholder="Deployment endpoint"
            aria-label="Deployment endpoint"
            onChange={(e) => {
              setEndpoint(e.target.value);
            }}
          />
          <Input
            value={label}
            placeholder="Name (optional)"
            aria-label="Deployment name"
            onChange={(e) => {
              setLabel(e.target.value);
            }}
          />
          {/*
            `type="password"` for the masking, and three opt-outs because a
            browser offering to SAVE this, or a spellchecker shipping the value to
            a remote dictionary, defeats the masking by another route.

            `new-password` rather than `off`: on a password field the browsers
            deliberately DISREGARD `off`, so that password managers keep working
            on sites that set it. `new-password` is the value that actually
            suppresses autofill and the save prompt — `off` would have been an
            assertion that passes while the property it names is not obtained.
          */}
          <Input
            className="sm:col-span-2"
            type="password"
            name="aka-access-key"
            value={accessKey}
            placeholder="Access key"
            aria-label="Access key"
            autoComplete="new-password"
            spellCheck={false}
            autoCorrect="off"
            onChange={(e) => {
              setAccessKey(e.target.value);
            }}
          />
          {holdsMachineWide ? (
            <p className="text-xs text-text-3 sm:col-span-2" data-slot="attach-mode-managed">
              {ATTACH_MODE_MANAGED_NOTICE}
            </p>
          ) : (
            <div className="sm:col-span-2" data-slot="attach-mode">
              <span id="attach-mode-label" className="mb-2 block text-xs font-medium text-text">
                {ATTACH_MODE_LABEL}
              </span>
              <ChoiceGroup
                name="attach-mode"
                labelledBy="attach-mode-label"
                choices={ATTACH_MODE_CHOICES}
                value={selected}
                onChange={(value) => {
                  setMode(value);
                }}
                disabled={busy === true}
              />
            </div>
          )}
          <p className="text-xs text-text-3 sm:col-span-2" data-slot="attach-key-hint">
            {ATTACH_KEY_HINT}
          </p>
          <div className="sm:col-span-2">
            <Button
              variant="solid"
              tone="primary"
              size="sm"
              disabled={
                busy === true ||
                !canAttach(endpoint, accessKey) ||
                (!holdsMachineWide && selected === null)
              }
              onClick={() => {
                submitAttach(
                  {
                    endpoint,
                    label,
                    accessKey,
                    mode: holdsMachineWide ? undefined : (selected ?? undefined),
                  },
                  () => {
                    setAccessKey('');
                  },
                  onAttach,
                );
              }}
              data-slot="attach-button"
            >
              {ATTACH_LABEL}
            </Button>
          </div>
        </div>
      ) : (
        <p className="mt-3 text-xs text-text-3" data-slot="connection-unavailable">
          {CONNECTION_UNAVAILABLE_NOTICE}
        </p>
      )}
    </div>
  );
}
