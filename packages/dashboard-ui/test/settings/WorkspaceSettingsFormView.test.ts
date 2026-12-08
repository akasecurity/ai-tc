import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import type { CredentialState, ManagedContext, WorkspaceSettings } from '@akasecurity/schema';
import {
  BUILTIN_POLICIES,
  HISTORY_SYNC_PAYLOAD_VERSION,
  KNOWN_BUILTIN_IDS,
  RedactFallback,
  TriageHit,
  VAULT_CONSENT_VERSION,
  WEB_CHAT_ACCOUNT_CONSENT_VERSION,
  WEB_CHAT_CAPTURE_CONSENT_VERSION,
  WORKSPACE_SETTINGS_SPEC_VERSION,
} from '@akasecurity/schema';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, expectTypeOf, it } from 'vitest';

import {
  ATTACH_KEY_HINT,
  canAttach,
  CONNECTION_ATTACHED_DESCRIPTION,
  CONNECTION_ATTACHED_LABEL,
  CONNECTION_CREDENTIAL_MISSING_NOTICE,
  CONNECTION_CREDENTIAL_UNUSABLE_NOTICE,
  CONNECTION_FORWARDING_NOTICE,
  CONNECTION_INACTIVE_BADGE,
  CONNECTION_STANDALONE_DESCRIPTION,
  CONNECTION_UNAVAILABLE_NOTICE,
  DETACH_EXPLANATION,
  DETACH_MANAGED_NOTICE,
  HANDLING_SECTION_DESCRIPTION,
  HANDLING_SECTION_LABEL,
  HANDLING_SECTION_LINK_LABEL,
  HISTORICAL_CHOICES,
  HISTORICAL_SECTION_DESCRIPTION,
  HISTORICAL_SECTION_LABEL,
  HISTORY_SYNC_CHOICES,
  HISTORY_SYNC_CHOICES_SCOPED,
  HISTORY_SYNC_ROW_DESCRIPTION,
  HISTORY_SYNC_ROW_DESCRIPTION_SCOPED,
  HISTORY_SYNC_SECTION_DESCRIPTION,
  HISTORY_SYNC_SECTION_DESCRIPTION_SCOPED,
  HISTORY_SYNC_SECTION_LABEL,
  HISTORY_SYNC_STALE_BADGE,
  HISTORY_SYNC_STALE_NOTICE,
  HISTORY_SYNC_STALE_NOTICE_SCOPED,
  INLINE_REVEAL_CHOICES,
  INLINE_REVEAL_SECTION_DESCRIPTION,
  managedUnrecognizedNotice,
  MODEL_JUDGE_CHOICES,
  MODEL_JUDGE_SECTION_DESCRIPTION,
  MODEL_JUDGE_SECTION_LABEL,
  REDACT_FALLBACK_CHOICES,
  REDACT_FALLBACK_SECTION_DESCRIPTION,
  REDACT_FALLBACK_SECTION_LABEL,
  RETAIN_DAYS_MAX,
  RETAIN_DAYS_MIN,
  submitAttach,
  VAULT_CHOICES,
  VAULT_SECTION_DESCRIPTION,
  VAULT_SECTION_LABEL,
  VAULT_STALE_BADGE,
  VAULT_STALE_NOTICE,
  vaultChoiceOf,
  vaultConsentStale,
  WEB_CHAT_ACCOUNT_CHOICES,
  WEB_CHAT_ACCOUNT_SECTION_DESCRIPTION,
  WEB_CHAT_CHOICES,
  WEB_CHAT_SECTION_DESCRIPTION,
  WEB_CHAT_SECTION_LABEL,
  WEB_CHAT_STALE_BADGE,
  WEB_CHAT_STALE_NOTICE,
  WEB_CHAT_WITHHELD_BADGES,
  WEB_CHAT_WITHHELD_NOTICES,
  webChatCaptureStale,
  WorkspaceSettingsFormView,
  type WorkspaceSettingsFormViewProps,
} from '../../src/settings/WorkspaceSettingsFormView.tsx';

// Nothing on this page happens on a hook, and nothing happens the moment it is
// saved: settings.policy is a stored default that drives no runtime enforcement
// (per-category Policies do), and historical access is a consent grant read when
// a scan runs. So these four phrasings are false whichever control they describe.
//
// web-ui/test/pages/settings-page-head.test.ts bans these plus a verb class
// (takes effect / applied / enforced) on the page subtitle. That extra ban is
// deliberately NOT applied here: the subtitle speaks for every control at once,
// so any live-effect verb in it is false, while a section describes one control
// and may legitimately say when that control takes effect. The lists are
// duplicated rather than shared because @akasecurity/dashboard-ui exposes only
// src/, and the CLI inlines that whole package — exporting a ban list would ship
// test-only constants in the published binary.
const ALWAYS_FALSE = [/next hook/i, /nothing is altered/i, /immediately/i, /right away/i];

// Every string the form renders: each section's heading and description, and
// each choice's label and description.
const FORM_COPY: Record<string, string> = {
  HANDLING_SECTION_LABEL,
  HANDLING_SECTION_DESCRIPTION,
  // The connection strings are swept like every other section's. They were the
  // one block of copy in this file with no honesty coverage at all, and the
  // attached description shipped claiming an exchange this build never performs.
  CONNECTION_STANDALONE_DESCRIPTION,
  CONNECTION_ATTACHED_DESCRIPTION,
  CONNECTION_FORWARDING_NOTICE,
  CONNECTION_UNAVAILABLE_NOTICE,
  CONNECTION_CREDENTIAL_MISSING_NOTICE,
  CONNECTION_CREDENTIAL_UNUSABLE_NOTICE,
  DETACH_MANAGED_NOTICE,
  HISTORICAL_SECTION_LABEL,
  HISTORICAL_SECTION_DESCRIPTION,
  VAULT_SECTION_LABEL,
  VAULT_SECTION_DESCRIPTION,
  HANDLING_SECTION_LINK_LABEL,
  REDACT_FALLBACK_SECTION_LABEL,
  REDACT_FALLBACK_SECTION_DESCRIPTION,
  ...Object.fromEntries(
    REDACT_FALLBACK_CHOICES.flatMap((c) => [
      [`REDACT_FALLBACK_CHOICES.${c.value}.label`, c.label],
      [`REDACT_FALLBACK_CHOICES.${c.value}.description`, c.description],
    ]),
  ),
  ...Object.fromEntries(
    HISTORICAL_CHOICES.flatMap((c) => [
      [`HISTORICAL_CHOICES.${c.value}.label`, c.label],
      [`HISTORICAL_CHOICES.${c.value}.description`, c.description],
    ]),
  ),
  MODEL_JUDGE_SECTION_LABEL,
  MODEL_JUDGE_SECTION_DESCRIPTION,
  ...Object.fromEntries(
    MODEL_JUDGE_CHOICES.flatMap((c) => [
      [`MODEL_JUDGE_CHOICES.${c.value}.label`, c.label],
      [`MODEL_JUDGE_CHOICES.${c.value}.description`, c.description],
    ]),
  ),
  HISTORY_SYNC_SECTION_LABEL,
  HISTORY_SYNC_SECTION_DESCRIPTION,
  ...Object.fromEntries(
    HISTORY_SYNC_CHOICES.flatMap((c) => [
      [`HISTORY_SYNC_CHOICES.${c.value}.label`, c.label],
      [`HISTORY_SYNC_CHOICES.${c.value}.description`, c.description],
    ]),
  ),
  HISTORY_SYNC_ROW_DESCRIPTION,
  HISTORY_SYNC_ROW_DESCRIPTION_SCOPED,
  HISTORY_SYNC_SECTION_DESCRIPTION_SCOPED,
  HISTORY_SYNC_STALE_NOTICE_SCOPED,
  ...Object.fromEntries(
    HISTORY_SYNC_CHOICES_SCOPED.flatMap((c) => [
      [`HISTORY_SYNC_CHOICES_SCOPED.${c.value}.label`, c.label],
      [`HISTORY_SYNC_CHOICES_SCOPED.${c.value}.description`, c.description],
    ]),
  ),
  ...Object.fromEntries(
    VAULT_CHOICES.flatMap((c) => [
      [`VAULT_CHOICES.${c.value}.label`, c.label],
      [`VAULT_CHOICES.${c.value}.description`, c.description],
    ]),
  ),
  WEB_CHAT_SECTION_LABEL,
  WEB_CHAT_SECTION_DESCRIPTION,
  WEB_CHAT_STALE_NOTICE,
  ...Object.fromEntries(
    WEB_CHAT_CHOICES.flatMap((c) => [
      [`WEB_CHAT_CHOICES.${c.value}.label`, c.label],
      [`WEB_CHAT_CHOICES.${c.value}.description`, c.description],
    ]),
  ),
};

describe('WorkspaceSettingsFormView copy', () => {
  it.each(Object.entries(FORM_COPY))('%s claims no live, altering effect', (_name, text) => {
    for (const claim of ALWAYS_FALSE) expect(text).not.toMatch(claim);
  });

  it('points enforcement at the per-detection assignment, and offers no control', () => {
    // The pointer names the axis that actually decides — the PER-DETECTION
    // assignment (installed_packs.policy_id), which is the only one that can
    // carry every archetype. It used to say "per-category Policies", which is a
    // different axis: that one stores an ActionTaken and cannot express
    // Redact & Vault at all.
    expect(HANDLING_SECTION_DESCRIPTION).toMatch(/per detection/i);
    expect(HANDLING_SECTION_DESCRIPTION).toMatch(/Detections page/);
    // And it is explicit that no global handling setting exists, because one
    // did, it drove nothing, and users read it as if it did.
    expect(HANDLING_SECTION_DESCRIPTION).toMatch(/no global handling setting/i);
  });

  it('offers the fallback as a degradation choice, not as a handling setting', () => {
    // The section it sits in says "There is no global handling setting", and
    // that sentence stays true only if this row never reads as one. So the copy
    // has to say what it does NOT do, in the same breath as what it does — a
    // control here that looked like a global Redact/Block switch would
    // contradict the line directly above it.
    expect(REDACT_FALLBACK_SECTION_DESCRIPTION).toMatch(/cannot be masked in place/i);
    expect(REDACT_FALLBACK_SECTION_DESCRIPTION).toMatch(
      /does not change what any detection is set to/i,
    );
    // And it names the two cases concretely rather than gesturing at "some
    // fields": a user cannot weigh Block against Warn without knowing that a
    // shell command and a URL are what is at stake.
    expect(REDACT_FALLBACK_SECTION_DESCRIPTION).toMatch(/shell command/i);
    expect(REDACT_FALLBACK_SECTION_DESCRIPTION).toMatch(/URL/);
  });

  it('offers exactly the three fallback values the schema allows', () => {
    // Derived from the stored vocabulary, so a value added to RedactFallback
    // fails here rather than being silently unreachable from the only surface
    // that sets it.
    expect(REDACT_FALLBACK_CHOICES.map((c) => c.value).sort()).toEqual(
      [...RedactFallback.options].sort(),
    );
  });

  it('says that a warning is invisible on the host that cannot print one', () => {
    // Antigravity's PreToolUse has no message channel, so wherever `warn` is
    // applied on that host it can differ from `monitor` only in the recorded
    // action. A user choosing "with a warning" would otherwise expect something
    // on screen. Asserted on the PROPERTY rather than on the host name, because
    // which hosts apply this choice at all moves as each is wired — the section
    // copy carries that, and each plugin's Known limitations is the authority.
    const warn = REDACT_FALLBACK_CHOICES.find((c) => c.value === 'warn');
    expect(warn?.description).toMatch(/no channel to print on/i);
  });

  it('names both of an attached machine\u2019s senders, not just the plugin', () => {
    // The sweep above bans a phrase list; it cannot see a sender that goes
    // unmentioned. This notice said only that the plugin forwards, which stopped
    // being the whole truth once a scan started from the dashboard forwarded the
    // register it records — leaving a consent surface describing half of what an
    // attached machine sends.
    expect(CONNECTION_FORWARDING_NOTICE).toMatch(/plugin forwards/i);
    expect(CONNECTION_FORWARDING_NOTICE).toMatch(/Scan page/);
    expect(CONNECTION_FORWARDING_NOTICE).toMatch(/Data Shares register/i);
    // And it says what does NOT cross, because the register is extracted from
    // source and a reader has no other way to know the source stays here.
    expect(CONNECTION_FORWARDING_NOTICE).toMatch(/never source text/i);
  });

  it('names every built-in archetype in the enforcement pointer', () => {
    // A user sent to the Detections page should already know what they will be
    // choosing between. Derived from the catalog so an added archetype fails
    // here rather than being silently absent from the one sentence that lists
    // them.
    for (const id of KNOWN_BUILTIN_IDS) {
      expect(HANDLING_SECTION_DESCRIPTION, `${id} is not named`).toContain(
        BUILTIN_POLICIES[id].name,
      );
    }
  });
});

// Granting 'full' here is the same consent the /aka:setup wizard collects, and it
// gates the wizard's history sweep — READING local surfaces, and nothing beyond
// that. Sending what the sweep finds to the model API is the distinct model-judge
// grant below, which the judge checks on every run. So this description has to
// scope itself to the read and hand the egress off to that control: copy that
// folds the two together tells a user who picked Full that they authorized a send
// they did not, and leaves them looking for a revocation lever on the wrong one.
describe('WorkspaceSettingsFormView historical-access copy', () => {
  const full = HISTORICAL_CHOICES.find((c) => c.value === 'full');

  it('offers the full grant', () => {
    expect(full).toBeDefined();
  });

  it('scopes the grant to reading and hands the egress to the separate consent', () => {
    expect(full?.description).toMatch(/reading them only/i);
    expect(full?.description).toMatch(/separate/i);
    expect(full?.description).toMatch(/model-judge consent/i);
  });

  // The earlier copy read "This also lets /aka:setup send what that scan finds —
  // raw values including any secrets and the surrounding transcript text — to the
  // model API". Describing that payload here is what makes the grant look like it
  // authorizes the send, so the payload belongs on the control that does.
  it('does not describe a payload this grant cannot authorize', () => {
    expect(full?.description).not.toMatch(/this also lets/i);
    expect(full?.description).not.toMatch(/raw values/i);
    expect(full?.description).not.toMatch(/transcript text/i);
    // The file path is dropped before egress (toJudgePayload) — no surface may
    // claim it crosses.
    expect(full?.description).not.toMatch(/file path/i);
  });

  it('does not present revocation as a recall', () => {
    expect(full?.description).toMatch(/cannot recall/i);
  });

  it('leaves the session-only default free of any egress', () => {
    const sessionOnly = HISTORICAL_CHOICES.find((c) => c.value === 'session-only');
    expect(sessionOnly?.description).not.toMatch(/model API/i);
  });
});

// The model-judge consent control is a DISTINCT grant from historical access.
// Its copy must make that separation clear and disclose what leaves the machine.
describe('WorkspaceSettingsFormView model-judge consent control', () => {
  it('offers exactly a grant and a revoke choice', () => {
    expect(MODEL_JUDGE_CHOICES.map((c) => c.value).sort()).toEqual(['granted', 'revoked']);
  });

  it('labels the section as its own consent, separate from historical access', () => {
    expect(MODEL_JUDGE_SECTION_LABEL).toMatch(/model-judge/i);
    expect(MODEL_JUDGE_SECTION_DESCRIPTION).toMatch(/separate consent from historical access/i);
  });

  it('discloses that findings go to the model API while the file path is not sent', () => {
    expect(MODEL_JUDGE_SECTION_DESCRIPTION).toMatch(/model API/);
    expect(MODEL_JUDGE_SECTION_DESCRIPTION).toMatch(/file path is never sent/i);
  });

  // maskText masks the secrets it DETECTS in the context window; non-secret text
  // in that window still crosses. Copy that says the window is masked outright
  // promises more than the engine delivers, so pin the qualified wording.
  it('scopes the masking claim to secrets in the context, not the whole window', () => {
    expect(MODEL_JUDGE_SECTION_DESCRIPTION).toMatch(/secrets in the surrounding context/i);
    expect(MODEL_JUDGE_SECTION_DESCRIPTION).toMatch(/masked/i);
  });

  it('defaults to revoked wording never assuming the grant', () => {
    const revoked = MODEL_JUDGE_CHOICES.find((c) => c.value === 'revoked');
    expect(revoked?.description).toMatch(/never assumed/i);
  });

  // This control is the only surface that authorizes the send, so it carries the
  // whole payload disclosure — not a euphemistic "sends findings". "Findings"
  // reads as the masked rows shown elsewhere in the dashboard; what actually
  // crosses is the raw value, a sized window of transcript text, and the labels
  // the finding was scored with.
  //
  // `on either side` is load-bearing, not decoration: CONTEXT_RADIUS is applied
  // to BOTH ends of the match span (history/scan.ts), so the window is ~240
  // characters, not 120. A bare /120 characters/ assertion passes either way —
  // it proves the number is present, not that the claim is true — which is the
  // containment-not-truth failure these guards exist to retire.
  it('names the raw value, the sized context window, and the labels riding with them', () => {
    expect(MODEL_JUDGE_SECTION_DESCRIPTION).toMatch(/raw, unmasked value/i);
    expect(MODEL_JUDGE_SECTION_DESCRIPTION).toMatch(
      /120 characters of surrounding transcript text on either side/,
    );
    expect(MODEL_JUDGE_SECTION_DESCRIPTION).toMatch(/severity/i);
  });

  it('does not present revocation as a recall of what was already sent', () => {
    expect(MODEL_JUDGE_SECTION_DESCRIPTION).toMatch(/cannot recall/i);
  });

  // Derived from the schema rather than pinned to a phrase. `toJudgePayload` is
  // disclosed-by-default — `{ ...hit }` minus three deletes — so a new TriageHit
  // field crosses to the model API with no code edit. The plugin's
  // judge.test.ts classification case is the only other exhaustiveness guard, and
  // a one-line append to its DISCLOSED list silences it without moving any copy
  // assertion. This table is what makes a widened payload red on the control that
  // authorizes the send, which is what CLAUDE.md §4 promises.
  //
  // Copied here rather than shared with the plugin's suites: this is a separate
  // package and words the same fields differently, the same reason expectNoEchoOf
  // is copied rather than imported (conventions/testing.md).
  const BLURB_DISCLOSURE: Record<keyof typeof TriageHit.shape, RegExp | null> = {
    rawMatch: /raw, unmasked value/i,
    context: /transcript text on either side/i,
    ruleId: /\brule\b/i,
    category: /category/i,
    severity: /severity/i,
    maskedMatch: /masked value/i,
    confidence: /confidence/i,
    id: /counter/i,
    // Dropped by toJudgePayload before egress — nothing to disclose.
    filePath: null,
    valueFingerprint: null,
    keyVersion: null,
  };

  it('classifies every TriageHit field as named-in-the-blurb or dropped', () => {
    expect(Object.keys(BLURB_DISCLOSURE).sort()).toEqual(Object.keys(TriageHit.shape).sort());
  });

  it.each(Object.entries(BLURB_DISCLOSURE).filter((e): e is [string, RegExp] => e[1] !== null))(
    'names the disclosed field %s',
    (_field, pattern) => {
      expect(MODEL_JUDGE_SECTION_DESCRIPTION).toMatch(pattern);
    },
  );

  // The choice a user actually clicks carries the CLASS of data and the SIZE of
  // the window — the two facts that change the decision. The full label
  // enumeration (rule/category/severity/masked value/confidence/counter) stays in
  // the section blurb above, where the schema table enforces it: those are
  // non-sensitive, and stacking them into the radio would bury the raw-value
  // warning in a list, making the label less readable rather than more. So this is
  // a deliberate split, not an omission.
  it('names the raw value and the sized window on the grant choice itself', () => {
    const granted = MODEL_JUDGE_CHOICES.find((c) => c.value === 'granted');
    expect(granted?.description).toMatch(/raw, unmasked value/i);
    expect(granted?.description).toMatch(/120 characters of surrounding context on either side/);
    expect(granted?.description).toMatch(/model API/i);
  });
});

// The vault grant is a custody change: 'on' means detected values survive as
// recoverable ciphertext instead of being destroyed, and the pointers that
// replace them are legible to anyone who can read the files they land in. The
// copy must disclose both, and must not present switching off as an eraser.
describe('WorkspaceSettingsFormView vault-consent section', () => {
  const off = VAULT_CHOICES.find((c) => c.value === 'off');
  const on = VAULT_CHOICES.find((c) => c.value === 'on');

  it('offers exactly the off/on pair, with off marked as the default', () => {
    expect(VAULT_CHOICES.map((c) => c.value)).toEqual(['off', 'on']);
    expect(off?.label).toMatch(/default/i);
  });

  it('derives the current choice from the stored grant: present → on, absent → off', () => {
    expect(vaultChoiceOf(undefined)).toBe('off');
    expect(
      vaultChoiceOf({
        acknowledgedAt: '2026-01-01T00:00:00.000Z',
        version: VAULT_CONSENT_VERSION,
      }),
    ).toBe('on');
  });

  it("discloses what 'on' stores: recoverable copies of secrets, encrypted, on this machine", () => {
    expect(on?.description).toMatch(/recoverable/i);
    expect(on?.description).toMatch(/encrypted/i);
    expect(on?.description).toMatch(/this machine/i);
    expect(on?.description).toMatch(/secrets/i);
  });

  it('discloses what the pointers reveal, and to whom', () => {
    expect(on?.description).toMatch(/where each secret is used/i);
    expect(on?.description).toMatch(/share the same secret/i);
    expect(on?.description).toMatch(/anyone who can read/i);
  });

  it('does not present switching off as an eraser — the CLI purge is', () => {
    expect(on?.description).toMatch(/does not erase/i);
    expect(on?.description).toMatch(/purging the vault from the dashboard's Vault page/i);
  });

  it('keeps the off default free of any storage', () => {
    expect(off?.description).toMatch(/nothing recoverable is stored/i);
  });

  it('emits only the choice string — no acknowledgedAt/version leaves the form', () => {
    // The grant object is stamped by the server action; the form's save payload
    // carries the bare 'off' | 'on' string and nothing a client could forge.
    type Emitted = Parameters<WorkspaceSettingsFormViewProps['onSave']>[0]['vaultConsent'];
    expectTypeOf<Emitted>().toEqualTypeOf<'off' | 'on'>();
  });
});

describe('stale vault grant', () => {
  it('is stale only when a grant exists at an older version', () => {
    expect(vaultConsentStale(undefined)).toBe(false);
    expect(
      vaultConsentStale({
        acknowledgedAt: '2026-07-30T00:00:00.000Z',
        version: VAULT_CONSENT_VERSION,
      }),
    ).toBe(false);
    expect(
      vaultConsentStale({
        acknowledgedAt: '2026-07-30T00:00:00.000Z',
        version: VAULT_CONSENT_VERSION - 1,
      }),
    ).toBe(true);
  });

  it('the notice says vaulting is paused and how re-consent happens', () => {
    expect(VAULT_STALE_NOTICE).toContain('paused');
    expect(VAULT_STALE_NOTICE).toContain('re-consent');
  });
});

describe('inline reveal section', () => {
  it('offers the three modes with masked as the labelled default', () => {
    expect(INLINE_REVEAL_CHOICES.map((c) => c.value)).toEqual(['masked', 'full', 'off']);
    expect(INLINE_REVEAL_CHOICES[0]?.label).toContain('default');
  });

  // The full-mode copy is the risk disclosure the consent step defers to — it
  // must name the exposure, the cap, and the audit.
  it('full-mode copy names the risk, the cap, and the audit', () => {
    const full = INLINE_REVEAL_CHOICES.find((c) => c.value === 'full');
    expect(full?.description).toMatch(/shoulder-surfed|screen-shared/);
    expect(full?.description).toContain('two per message');
    expect(full?.description).toContain('audited');
  });

  it('the section states it is display-only', () => {
    expect(INLINE_REVEAL_SECTION_DESCRIPTION).toContain('Display-only');
  });
});

describe('stale grant enables the one-save re-consent', () => {
  const staleSettings: WorkspaceSettings = {
    specVersion: 5,
    runMode: 'standalone',
    policy: 'redact',
    historicalAccess: 'session-only',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
    vaultConsent: {
      acknowledgedAt: '2020-01-01T00:00:00.000Z',
      version: VAULT_CONSENT_VERSION + 1,
    },
  };

  it('renders the notice AND an enabled Save button, untouched', () => {
    const html = renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, {
        settings: staleSettings,
        onSave: () => undefined,
        busy: false,
      }),
    );
    expect(html).toContain('data-slot="vault-stale-notice"');
    // Present in the markup is NOT the same as visible: a collapsed <details>
    // still renders its children, so the notice must be inside a row the
    // browser has actually opened. Without this the whole warning can be
    // hidden by default and every assertion here stays green.
    const staleRow = html.slice(0, html.indexOf('data-slot="vault-stale-notice"'));
    const rowOpen = staleRow.lastIndexOf('<details');
    // Not inside a collapsed disclosure: no <details> encloses it.
    expect(rowOpen === -1 || staleRow.slice(rowOpen).includes('</details>')).toBe(true);
    // And the collapsed SUMMARY carries the contradiction too, because the row
    // otherwise reads "Allow vaulting" on a machine where vaulting is paused.
    expect(html).toContain('data-slot="row-alert"');
    expect(html).toContain(VAULT_STALE_BADGE);
    // The documented recovery is ONE save with 'on' selected — so the button
    // must not be disabled by the form starting clean.
    // React renders the boolean attribute as disabled="" — the Tailwind
    // `disabled:` variant classes must not trip this assertion.
    const saveButton = /<button[^>]*>(?:[^<]*Save changes[^<]*)<\/button>/.exec(html)?.[0] ?? '';
    expect(saveButton).not.toBe('');
    expect(saveButton).not.toContain('disabled=""');
  });
});

// The history-sync equivalent, and the reason it exists is a defect the vault
// row never had: `initialHistorySync` used to be VALIDITY-derived, so a payload
// bump rendered a real grant as 'Not shared' with the form clean. Nothing was
// visibly wrong — and the next unrelated save submitted `historySyncConsent:
// false`, which the server action maps to `undefined` and DELETES, taking
// acknowledgedAt with it. The user was never asked; the grant simply vanished.
// The v3 payload, asserted against the copy that describes it. The schema's
// tripwire (packages/schema, "the payload version and its disclosure move
// together") fails on a bump and names this file; these are the claims it sends
// the author here to check. Substance, never headings — the whole failure mode
// is copy that still reads plausibly while describing a narrower payload.
describe('history-sync disclosure states what payload v3 sends', () => {
  it('names the captured text, the masking, and what declining costs', () => {
    // The widening: captured text is inside the grant now.
    expect(HISTORY_SYNC_SECTION_DESCRIPTION).toContain('INCLUDES ITS TEXT');
    // ...and the masking is part of the claim, but only as the CONDITIONAL it
    // is: a span is masked where the policy assigned its detection is redact or
    // block, and not otherwise. A bare match on `masked` was what this used to
    // assert, and it went on passing after at-rest masking started following
    // the assigned policy — which is how the copy came to promise a guarantee
    // the product no longer gives. So pin the condition and the default with it.
    expect(HISTORY_SYNC_SECTION_DESCRIPTION).toContain('masked only where that policy is redact');
    expect(HISTORY_SYNC_SECTION_DESCRIPTION).toContain('under monitor or warn');
    expect(HISTORY_SYNC_SECTION_DESCRIPTION).toContain('No detection ships on redact or block');
    // Declining must not be sold as "this stops sending"; live sending remains.
    expect(HISTORY_SYNC_SECTION_DESCRIPTION).toContain('Live sending is part of being attached');
    expect(HISTORY_SYNC_SECTION_DESCRIPTION).toContain('kept and sent later either way');
    // The pre-attach half of the grant did not go away when v2 widened it.
    expect(HISTORY_SYNC_SECTION_DESCRIPTION).toContain('before it attached');
  });

  it('does not still claim prompts and replies are never sent', () => {
    // The exact v1 sentence, which v2 makes false. A guard on the NEW wording
    // alone would pass with this left sitting beside it.
    const all = [
      HISTORY_SYNC_SECTION_DESCRIPTION,
      ...HISTORY_SYNC_CHOICES.map((c) => c.description),
    ].join(' ');
    expect(all).not.toContain('never the prompts or replies themselves');
    expect(all).not.toContain('Prompts and assistant replies are not sent');
    // The v2 sentence, which v3 makes false: the pre-attach backlog is no
    // longer structural-only, so nothing may still claim it is "the record of
    // activity only".
    expect(all).not.toContain('the record of activity only');
  });

  it('does not still promise every detected secret is masked', () => {
    // The unconditional masking claim, which the per-detection at-rest rule
    // makes false for monitor and warn. Pinned in both directions for the same
    // reason as the sentence above: new wording beside the old one reads green.
    const all = [
      HISTORY_SYNC_SECTION_DESCRIPTION,
      ...HISTORY_SYNC_CHOICES.map((c) => c.description),
    ].join(' ');
    expect(all).not.toContain('every secret this machine detected is masked first');
    expect(all).not.toContain('with detected secrets masked');
  });

  it('offers the paused grant a way back that names what changed', () => {
    expect(HISTORY_SYNC_STALE_NOTICE).toContain('older version');
    expect(HISTORY_SYNC_STALE_NOTICE).toContain('re-consent');
  });
});

describe('stale history-sync grant', () => {
  const ENDPOINT = 'https://plane.example.com';
  const attached = (consent: WorkspaceSettings['historySyncConsent']): WorkspaceSettings => ({
    specVersion: 6,
    runMode: 'attached',
    controlPlane: { endpoint: ENDPOINT, attachedAt: '2020-01-01T00:00:00.000Z' },
    policy: 'redact',
    historicalAccess: 'session-only',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
    historySyncConsent: consent,
  });

  const render = (settings: WorkspaceSettings): string =>
    renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, { settings, onSave: () => undefined, busy: false }),
    );

  it('shows the paused badge and an opened row, and does NOT pre-assert consent', () => {
    const html = render(
      attached({
        acknowledgedAt: '2020-01-01T00:00:00.000Z',
        payloadVersion: HISTORY_SYNC_PAYLOAD_VERSION - 1,
        endpoint: ENDPOINT,
      }),
    );
    expect(html).toContain('data-slot="history-sync-stale-notice"');
    // Same collapsed-<details> trap as the vault case: rendered is not visible.
    const staleRow = html.slice(0, html.indexOf('data-slot="history-sync-stale-notice"'));
    const rowOpen = staleRow.lastIndexOf('<details');
    // Not inside a collapsed disclosure: no <details> encloses it.
    expect(rowOpen === -1 || staleRow.slice(rowOpen).includes('</details>')).toBe(true);
    expect(html).toContain(HISTORY_SYNC_STALE_BADGE);
    // THE FAIL-OPEN GUARD. The submit handler asserts whatever this row is
    // seeded with, so a stale grant seeded 'Shared' would let a user who came to
    // change something else stamp a fresh v2 grant by clicking Save — silently
    // re-consenting to a widened payload. It must read 'Not shared' until the
    // user says otherwise; the badge and notice are what explain why.
    // Anchored on the choice COPY, because the radios carry no value attribute —
    // selection is `checked` on the label that holds the description.
    const grantedCopy = HISTORY_SYNC_CHOICES.find((c) => c.value === 'granted')?.description ?? '';
    const revokedCopy = HISTORY_SYNC_CHOICES.find((c) => c.value === 'revoked')?.description ?? '';
    expect(grantedCopy).not.toBe('');
    const labelHolding = (copy: string): string => {
      const at = html.indexOf(copy);
      return html.slice(html.lastIndexOf('<label', at), at);
    };
    expect(labelHolding(grantedCopy)).not.toContain('checked');
    expect(labelHolding(revokedCopy)).toContain('checked');
    // The SUBMIT side of this property — that an untouched row sends
    // 'unchanged' rather than a boolean — is covered where it can actually be
    // driven, in web-ui's settings action suite. Static markup cannot click, so
    // a render-level assertion about the payload would only restate the seed.
    //
    // And the form starts clean, so an untouched Save is not even offered.
    const saveButton = /<button[^>]*>(?:[^<]*Save changes[^<]*)<\/button>/.exec(html)?.[0] ?? '';
    expect(saveButton).toContain('disabled=""');
  });

  // THE SAFETY CASE, which the vault row has no analogue for because a vault
  // grant names no deployment. A grant given to ANOTHER endpoint must read as
  // no grant: no paused badge, and a clean form, so that no single save can
  // quietly re-point this machine's activity at a deployment the user never
  // chose. If this regresses, the bug is invisible — the row just looks helpful.
  it('does not offer a re-consent for a grant naming a different deployment', () => {
    const html = render(
      attached({
        acknowledgedAt: '2020-01-01T00:00:00.000Z',
        payloadVersion: HISTORY_SYNC_PAYLOAD_VERSION - 1,
        endpoint: 'https://someone-else.example.com',
      }),
    );
    expect(html).not.toContain('data-slot="history-sync-stale-notice"');
    expect(html).not.toContain(HISTORY_SYNC_STALE_BADGE);
    const saveButton = /<button[^>]*>(?:[^<]*Save changes[^<]*)<\/button>/.exec(html)?.[0] ?? '';
    expect(saveButton).toContain('disabled=""');
  });

  // A current grant is not paused; the row is an ordinary "Shared".
  it('shows no paused badge for a grant covering the current payload', () => {
    const html = render(
      attached({
        acknowledgedAt: '2020-01-01T00:00:00.000Z',
        payloadVersion: HISTORY_SYNC_PAYLOAD_VERSION,
        endpoint: ENDPOINT,
      }),
    );
    expect(html).not.toContain('data-slot="history-sync-stale-notice"');
    expect(html).not.toContain(HISTORY_SYNC_STALE_BADGE);
  });
});

// The Connection section and the administrative-lock affordance. Neither had any
// render coverage, and both are places where the rendered state IS the claim:
// a locked control that only looks disabled, or an attached machine described as
// exchanging data it never exchanges, is a lie the type system cannot catch.
describe('the connection section', () => {
  const base: WorkspaceSettings = {
    specVersion: 1,
    runMode: 'standalone',
    policy: 'redact',
    historicalAccess: 'session-only',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
  };

  const attached: WorkspaceSettings = {
    ...base,
    runMode: 'attached',
    controlPlane: {
      endpoint: 'https://aka.acme.internal',
      label: 'Acme Prod',
      attachedAt: '2026-02-02T00:00:00.000Z',
    },
  };

  const render = (props: Partial<Parameters<typeof WorkspaceSettingsFormView>[0]> = {}): string =>
    renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, {
        settings: base,
        onSave: () => undefined,
        ...props,
      }),
    );

  it('offers an attach form and no detach when standalone', () => {
    const html = render({ onAttach: () => undefined, onDetach: () => undefined });
    expect(html).toContain('data-slot="attach-form"');
    expect(html).not.toContain('data-slot="detach-button"');
    expect(html).toContain(CONNECTION_STANDALONE_DESCRIPTION);
  });

  it('offers a masked access-key field, and says where the key comes from', () => {
    const html = render({ onAttach: () => undefined, onDetach: () => undefined });

    // Masked, and opted out of the three browser features that would defeat
    // the masking by another route: a saved password, a spellchecker shipping
    // the value to a remote dictionary, and autocorrect rewriting it.
    //
    // Matched case-INSENSITIVELY. This renderer serialises these three as
    // `autoComplete` / `spellCheck` / `autoCorrect` rather than lowercasing
    // them; HTML attribute names are case-insensitive so a browser honours
    // them either way, and pinning the casing would fail on a renderer change
    // that broke nothing.
    expect(html).toContain('type="password"');
    expect(html).toContain('aria-label="Access key"');
    // `new-password`, not `off`: on a password field the browsers deliberately
    // DISREGARD `off`, so password managers keep working on sites that set it.
    // Asserting `off` would have been green while the property it stands for —
    // no autofill, no save prompt — was not obtained.
    expect(html).toMatch(/autocomplete="new-password"/i);
    expect(html).toMatch(/spellcheck="false"/i);
    expect(html).toMatch(/autocorrect="off"/i);
    // The kind is named because it is the one attach failure a user cannot
    // diagnose from the outside: an ingest key authenticates, then fails.
    expect(html).toContain(ATTACH_KEY_HINT);
  });

  it('clears the key BEFORE handing the attach off, not after it resolves', () => {
    // The ordering is the security property. The attach is async and the form
    // stays mounted across it, so clearing afterwards would leave the secret in
    // a live input for the whole round trip — including the failure case, where
    // the form stays on screen with the key still in it.
    const order: string[] = [];
    const clearKey = () => order.push('cleared');
    const onAttach = (...args: (string | undefined)[]) => order.push(`sent:${args.join('|')}`);

    submitAttach(
      { endpoint: '  https://aka.acme.internal ', label: ' Acme ', accessKey: '  aka_live_k  ' },
      clearKey,
      onAttach,
    );

    // Cleared first, and the trimmed key still reached the handler — the clear
    // must not race the value it is handing over.
    expect(order).toEqual(['cleared', 'sent:https://aka.acme.internal|Acme|aka_live_k']);
  });

  it('requires both halves of an attachment, whitespace not counting', () => {
    // The rule the button's disabled state enforces, tested where it can be
    // reached. An endpoint with no key is the case that matters: it writes a
    // descriptor with no credential, which every later surface reads as
    // attached-and-broken.
    expect(canAttach('https://aka.acme.internal', 'aka_live_k')).toBe(true);
    expect(canAttach('https://aka.acme.internal', '')).toBe(false);
    expect(canAttach('https://aka.acme.internal', '   ')).toBe(false);
    expect(canAttach('', 'aka_live_k')).toBe(false);
    expect(canAttach('   ', 'aka_live_k')).toBe(false);
    expect(canAttach('  https://aka.acme.internal  ', '  aka_live_k  ')).toBe(true);
  });

  it('ships the attach button disabled, with both fields empty', () => {
    // WHAT THIS DOES NOT COVER, said plainly because the title used to claim it:
    // that the button's `disabled` consults `canAttach`. ConnectionRow holds the
    // two fields in its own state with no way to seed them, so the only case
    // that renders has both empty — and swapping the condition back to
    // `endpoint.trim() === ''` leaves this green. The RULE is covered by
    // canAttach's own unit test above; the WIRE between them is not, and
    // pretending otherwise is worse than the gap.
    const html = render({ onAttach: () => undefined, onDetach: () => undefined });
    const at = html.indexOf('data-slot="attach-button"');
    expect(at).toBeGreaterThan(-1);
    expect(html.slice(Math.max(0, at - 400), at)).toContain('disabled');
  });

  it('offers a detach and names the deployment when attached', () => {
    const html = render({
      settings: attached,
      onAttach: () => undefined,
      onDetach: () => undefined,
    });
    expect(html).toContain('data-slot="detach-button"');
    expect(html).not.toContain('data-slot="attach-form"');
    // The label, not the raw endpoint, when one was supplied.
    expect(html).toContain('Acme Prod');
  });

  it('says plainly that the plugin forwards, on an attached machine', () => {
    // The honesty requirement, and it inverted when attached mode shipped. This
    // notice used to say the build carried no transport and sent nothing; it
    // renders on `attached &&` with no capability check, so it went on saying so
    // after the transport landed. An attached machine must be told it sends.
    expect(
      render({ settings: attached, onAttach: () => undefined, onDetach: () => undefined }),
    ).toContain('data-slot="connection-forwarding"');
  });

  it('states the unavailable notice when no attach handler is supplied', () => {
    // A surface that cannot attach says so rather than rendering a form whose
    // button does nothing.
    const html = renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, { settings: base, onSave: () => undefined }),
    );
    // With no onAttach the form is replaced by the notice.
    expect(html).toContain('data-slot="connection-unavailable"');
    expect(html).toContain(CONNECTION_UNAVAILABLE_NOTICE);
  });

  it('does not render the detach explanation when there is no detach button', () => {
    // The explanation describes a button. Rendered without one it reads as a
    // rendering fault rather than as this surface deliberately offering no exit.
    const html = render({ settings: attached, onAttach: () => undefined });
    expect(html).not.toContain('data-slot="detach-button"');
    expect(html).not.toContain(DETACH_EXPLANATION);
    expect(html).toContain('data-slot="detach-unavailable"');
  });

  it('pairs the explanation WITH the button when detach is available', () => {
    // The positive control for the case above.
    const html = render({
      settings: attached,
      onAttach: () => undefined,
      onDetach: () => undefined,
    });
    expect(html).toContain('data-slot="detach-button"');
    expect(html).toContain(DETACH_EXPLANATION);
    expect(html).not.toContain('data-slot="detach-unavailable"');
  });

  it('withholds detach and explains why when the connection is managed', () => {
    const html = render({
      settings: attached,
      onAttach: () => undefined,
      onDetach: () => undefined,
      managed: { present: true, organization: 'Acme', lockedFields: ['runMode'] },
    });
    expect(html).not.toContain('data-slot="detach-button"');
    expect(html).toContain('data-slot="connection-managed-notice"');
    expect(html).toContain('Acme');
    expect(html).toContain(DETACH_MANAGED_NOTICE);
  });

  // A PINNED mode with no lock — the shape a fleet kit ships. Nothing in
  // `lockedFields` says so, and the detach action refuses it all the same,
  // because the next read would put the attachment straight back. The host
  // reports that decision; the row has to withhold the button it would refuse.
  const pinnedNoLock = { present: true, organization: 'Acme', lockedFields: [] };

  it('withholds detach when the host reports the connection held, with nothing locked', () => {
    const html = render({
      settings: attached,
      onAttach: () => undefined,
      onDetach: () => undefined,
      managed: pinnedNoLock,
      connectionHeld: true,
    });
    expect(html).not.toContain('data-slot="detach-button"');
    expect(html).not.toContain(DETACH_EXPLANATION);
    expect(html).toContain('data-slot="connection-managed-notice"');
    expect(html).toContain('Acme');
    expect(html).toContain(DETACH_MANAGED_NOTICE);
  });

  it('withholds the attach form on a machine held standalone', () => {
    const html = render({
      onAttach: () => undefined,
      onDetach: () => undefined,
      managed: pinnedNoLock,
      connectionHeld: true,
    });
    expect(html).not.toContain('data-slot="attach-form"');
    expect(html).toContain('data-slot="connection-managed-notice"');
    expect(html).toContain('Acme');
  });

  it('still offers detach on a managed machine whose connection is not held', () => {
    // The positive control: a present administrator is not itself a hold — a pin
    // on the deployment alone leaves the detach the user's.
    const html = render({
      settings: attached,
      onAttach: () => undefined,
      onDetach: () => undefined,
      managed: pinnedNoLock,
      connectionHeld: false,
    });
    expect(html).toContain('data-slot="detach-button"');
    expect(html).not.toContain('data-slot="connection-managed-notice"');
  });
});

// React server-renders attributes in its own order — `disabled` lands BEFORE
// `name` — so an assertion that slices forward from the name attribute silently
// misses it and reports a working lock as broken. Read the whole element.
function inputFor(html: string, name: string): string {
  const at = html.indexOf(`name="${name}"`);
  if (at === -1) throw new Error(`no input named ${name} in the rendered form`);
  const open = html.lastIndexOf('<input', at);
  const close = html.indexOf('>', at);
  return html.slice(open, close + 1);
}

describe('administratively locked rows', () => {
  const settings: WorkspaceSettings = {
    specVersion: 1,
    runMode: 'standalone',
    policy: 'redact',
    historicalAccess: 'full',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
  };

  const lockedHtml = (): string =>
    renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, {
        settings,
        onSave: () => undefined,
        managed: { present: true, organization: 'Acme', lockedFields: ['historicalAccess'] },
      }),
    );

  it('actually DISABLES the inputs, not merely dims them', () => {
    // The property that matters: a row that only looked disabled would still be
    // reachable by keyboard and would still post a value the writer refuses.
    expect(inputFor(lockedHtml(), 'historicalAccess')).toContain('disabled');
  });

  it('says who decided, so a locked control is not read as a bug', () => {
    const html = lockedHtml();
    expect(html).toContain('data-slot="managed-notice"');
    expect(html).toContain('Acme');
  });

  it('leaves an UNLOCKED row editable on the same managed machine', () => {
    // Per-field locking is the whole point; an all-or-nothing lock would make
    // the managed layer far blunter than it claims to be.
    expect(inputFor(lockedHtml(), 'vaultInlineReveal')).not.toContain('disabled');
  });

  it('renders every row editable when nothing is managed', () => {
    // The positive control: without it, a form that disabled everything would
    // satisfy the disabled-check above.
    const html = renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, { settings, onSave: () => undefined }),
    );
    expect(inputFor(html, 'historicalAccess')).not.toContain('disabled');
    expect(html).not.toContain('data-slot="managed-notice"');
  });

  it('renders the redact-fallback row, and an administrator can lock it', () => {
    // It is a real control, not just copy: it renders inputs under its own
    // name, and the managed overlay reaches it the way it reaches every other
    // row — `redactFallback` is already a ManagedSettingKey.
    const html = renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, {
        settings,
        onSave: () => undefined,
        managed: {
          present: true,
          organization: 'Acme',
          lockedFields: ['redactFallback'],
        },
      }),
    );
    expect(inputFor(html, 'redactFallback')).toContain('disabled');
    expect(html).toContain('data-slot="managed-notice"');

    // The positive control: unmanaged, the same row is editable — so the
    // assertion above is a lock rather than a row that is always disabled.
    const open = renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, { settings, onSave: () => undefined }),
    );
    expect(inputFor(open, 'redactFallback')).not.toContain('disabled');
  });

  it('says when the administrator locked a key this build does not know', () => {
    // The lock is dropped rather than failing the file, so this line is the
    // only thing that tells the user a lock exists which is not being applied.
    // The known lock beside it must still hold.
    const html = renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, {
        settings,
        onSave: () => undefined,
        managed: {
          present: true,
          organization: 'Acme',
          lockedFields: ['historicalAccess'],
          unknownLockedCount: 1,
        },
      }),
    );
    expect(html).toContain('data-slot="managed-unrecognized"');
    expect(html).toContain('Acme locks 1 setting');
    expect(inputFor(html, 'historicalAccess')).toContain('disabled');
  });

  it('renders the same notice for an unrecognised pin that carries no lock', () => {
    // A pin alone reaches the page through the same slot, so the slot names
    // both halves rather than locks only.
    const html = renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, {
        settings,
        onSave: () => undefined,
        managed: {
          present: true,
          organization: 'Acme',
          lockedFields: [],
          unknownValueCount: 1,
        },
      }),
    );
    expect(html).toContain('data-slot="managed-unrecognized"');
    expect(html).toContain('Acme pins 1 setting');
  });

  it('says nothing about unrecognized settings when every lock is known', () => {
    expect(lockedHtml()).not.toContain('data-slot="managed-unrecognized"');
  });

  it('words the unknown-lock notice for one and for several, and never on an unmanaged machine', () => {
    const one = managedUnrecognizedNotice({
      present: true,
      lockedFields: [],
      unknownLockedCount: 1,
    });
    expect(one).toContain('Your organization locks 1 setting');
    expect(one).toContain('apply it.');
    const several = managedUnrecognizedNotice({
      present: true,
      organization: 'Acme',
      lockedFields: [],
      unknownLockedCount: 2,
    });
    expect(several).toContain('Acme locks 2 settings');
    expect(several).toContain('apply them.');
    // Gated on `present` like isFieldManaged: a stale context must not
    // announce locks from an administrator who is not there.
    expect(
      managedUnrecognizedNotice({ present: false, lockedFields: [], unknownLockedCount: 1 }),
    ).toBeUndefined();
    expect(managedUnrecognizedNotice({ present: true, lockedFields: [] })).toBeUndefined();
  });

  it('words the same notice for an unrecognised PIN, which is the silent half', () => {
    // A pin with no lock is a supported shape — the schema's own comment calls
    // it a default the user may still change — so an administrator writing one
    // against a newer key got nothing applied and nothing said. The lock half
    // had a notice; this is the same sentence covering the other half.
    const one = managedUnrecognizedNotice({
      present: true,
      lockedFields: [],
      unknownValueCount: 1,
    });
    expect(one).toContain('Your organization pins 1 setting');
    expect(one).toContain('apply it.');
    const several = managedUnrecognizedNotice({
      present: true,
      organization: 'Acme',
      lockedFields: [],
      unknownValueCount: 2,
    });
    expect(several).toContain('Acme pins 2 settings');
    expect(several).toContain('apply them.');
    expect(
      managedUnrecognizedNotice({ present: false, lockedFields: [], unknownValueCount: 1 }),
    ).toBeUndefined();
  });

  it('counts pins and locks separately inside one sentence', () => {
    // Not one merged count, and not two sentences. The two send an
    // administrator to different lines of their own file: an unapplied lock
    // leaves a control they meant to freeze editable, an unapplied pin leaves a
    // default they meant to set unset.
    const both = managedUnrecognizedNotice({
      present: true,
      organization: 'Acme',
      lockedFields: [],
      unknownLockedCount: 1,
      unknownValueCount: 2,
    });

    expect(both).toBe(
      'Acme pins 2 settings and locks 1 setting this version of AKA does not recognize. ' +
        'Update AKA to apply them.',
    );
  });

  it('says "them" once the two halves total more than one', () => {
    // The pluralisation reads the TOTAL, not either half. One pin and one lock
    // is two unapplied decisions, and a sentence ending "apply it" would name
    // one of them.
    expect(
      managedUnrecognizedNotice({
        present: true,
        lockedFields: [],
        unknownLockedCount: 1,
        unknownValueCount: 1,
      }),
    ).toContain('apply them.');
  });
});

describe('the enforcement pointer', () => {
  const settings: WorkspaceSettings = {
    specVersion: 1,
    runMode: 'standalone',
    policy: 'redact',
    historicalAccess: 'session-only',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
  };

  it('links to the Detections page and offers no control of its own', () => {
    const html = renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, { settings, onSave: () => undefined }),
    );
    expect(html).toContain('data-slot="enforcement-pointer"');
    expect(html).toContain('href="/detections"');
    expect(html).toContain(HANDLING_SECTION_LINK_LABEL);
    // No radio group for handling — that is the whole point of the section.
    expect(html).not.toContain('name="policy"');
  });

  it('honours an injected href so the package stays router-agnostic', () => {
    const html = renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, {
        settings,
        onSave: () => undefined,
        detectionsHref: '/app/detections',
      }),
    );
    expect(html).toContain('href="/app/detections"');
  });
});

// ─── The credential half of an attachment ────────────────────────────────────
//
// `runMode: 'attached'` is only half of a working attachment. The other half is
// a usable credential file, and when it is missing or was minted for a
// different deployment the machine sends and receives nothing while every
// surface still says "Attached". `aka status` has always been able to say so;
// this view could not, because it renders from `WorkspaceSettings` alone.
//
// What makes this honest to show — where a live handshake would not be — is
// that the credential is a LOCAL fact. The page is not claiming anything about
// whether the deployment answered; it is reporting what is on this disk.
describe('the connection section, credential state', () => {
  const base: WorkspaceSettings = {
    specVersion: 1,
    runMode: 'standalone',
    policy: 'redact',
    historicalAccess: 'session-only',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
  };

  const attached: WorkspaceSettings = {
    ...base,
    runMode: 'attached',
    controlPlane: {
      endpoint: 'https://aka.acme.internal',
      label: 'Acme Prod',
      attachedAt: '2026-02-02T00:00:00.000Z',
    },
  };

  const render = (props: Partial<WorkspaceSettingsFormViewProps> = {}): string =>
    renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, {
        settings: attached,
        onSave: () => undefined,
        ...props,
      }),
    );

  // A VERDICT AND NOTHING ELSE, which is the whole of the usable branch. This
  // package is presentational and its props are handed across a client boundary
  // by at least one host, so the type it takes cannot carry a credential — and
  // the view has never read one: `credentialNotice` branches on `usable` and
  // `reason`.
  const usable: CredentialState = { usable: true };

  it('says nothing extra when the credential is usable', () => {
    const html = render({ credentialState: usable });
    expect(html).not.toContain('data-slot="connection-credential-notice"');
    expect(html).toContain(CONNECTION_ATTACHED_LABEL);
    expect(html).not.toContain(CONNECTION_INACTIVE_BADGE);
  });

  // The host may not supply the state at all — the CLI inlines this package and
  // renders the same view. An absent prop must leave the surface exactly as it
  // was rather than accusing a working machine of being broken.
  it('says nothing extra when the host supplies no credential state', () => {
    const html = render();
    expect(html).not.toContain('data-slot="connection-credential-notice"');
    expect(html).toContain(CONNECTION_ATTACHED_LABEL);
  });

  it('names a missing credential, and stops calling the machine attached', () => {
    const html = render({ credentialState: { usable: false, reason: 'absent' } });
    expect(html).toContain(CONNECTION_CREDENTIAL_MISSING_NOTICE);
    expect(html).toContain(CONNECTION_INACTIVE_BADGE);
  });

  // Four different reasons, one message. A user cannot act differently on
  // "malformed" than on "unreadable" — the fix is the same in every case — and
  // naming the internal distinction would be describing our parser rather than
  // their machine.
  it.each(['untrusted-file', 'unreadable', 'malformed', 'unsafe-endpoint'] as const)(
    'reports a %s credential as unusable',
    (reason) => {
      const html = render({ credentialState: { usable: false, reason } });
      expect(html).toContain(CONNECTION_CREDENTIAL_UNUSABLE_NOTICE);
      expect(html).toContain(CONNECTION_INACTIVE_BADGE);
    },
  );

  // The one reason that carries data, and the only one a user can act on in two
  // different directions — so both endpoints have to be on screen or the advice
  // is unfollowable.
  it('names both endpoints on a mismatch', () => {
    const html = render({
      credentialState: {
        usable: false,
        reason: 'endpoint-mismatch',
        credentialEndpoint: 'https://old.acme.internal',
        settingsEndpoint: 'https://aka.acme.internal',
      },
    });
    expect(html).toContain('https://old.acme.internal');
    expect(html).toContain('https://aka.acme.internal');
    expect(html).toContain(CONNECTION_INACTIVE_BADGE);
  });

  // A standalone machine is not "missing" a credential — it is not supposed to
  // have one. Reporting absence there would turn the ordinary state into a
  // fault.
  it('reports nothing on a standalone machine', () => {
    const html = render({ settings: base, credentialState: { usable: false, reason: 'absent' } });
    expect(html).not.toContain('data-slot="connection-credential-notice"');
    expect(html).not.toContain(CONNECTION_INACTIVE_BADGE);
  });
});

// The browser extension's web-chat capture is its own versioned grant, because
// it writes down a class of thing nothing wrote down before: per-turn model and
// token metadata, the tool calls a reply made, and the reply's own text. Its
// copy has three jobs — name what is recorded, keep enforcement out of the
// bargain, and refuse to present revocation as an eraser.
describe('WorkspaceSettingsFormView web-chat capture control', () => {
  const revoked = WEB_CHAT_CHOICES.find((c) => c.value === 'revoked');
  const granted = WEB_CHAT_CHOICES.find((c) => c.value === 'granted');

  it('offers exactly a grant and a revoke choice', () => {
    expect(WEB_CHAT_CHOICES.map((c) => c.value).sort()).toEqual(['granted', 'revoked']);
  });

  it('labels the section as its own consent for the browser extension', () => {
    expect(WEB_CHAT_SECTION_LABEL).toMatch(/web chat/i);
    expect(WEB_CHAT_SECTION_DESCRIPTION).toMatch(/browser extension/i);
  });

  it('names every class of thing the grant covers', () => {
    // Each of these is a row or a column that would not exist without the
    // grant. A blurb that says "records your chats" names none of them.
    for (const claim of [/\bmodel\b/i, /token/i, /tool call/i, /reply text/i]) {
      expect(WEB_CHAT_SECTION_DESCRIPTION, `${String(claim)} is not named`).toMatch(claim);
    }
  });

  // A stored reply is masked only where the detection that flagged the value
  // resolves to redact or stronger — the shared capture path filters on exactly
  // that — and no detection ships on redact or block, so on a default install the
  // reply text is stored as it was seen. Copy promising a span-by-span mask
  // offers a protection this build does not perform, on the one surface where
  // that claim is what a person weighs. Pinned on BOTH strings, because the
  // affirmative choice is what is read at the moment of granting.
  it('qualifies masking by the detection policy rather than promising it outright', () => {
    for (const copy of [WEB_CHAT_SECTION_DESCRIPTION, granted?.description ?? '']) {
      expect(copy).not.toBe('');
      expect(copy).toMatch(/masked only where/i);
      expect(copy).toMatch(/redact/i);
      expect(copy).toMatch(/monitor/i);
      expect(copy).not.toMatch(/masked at every detected span/i);
      expect(copy).not.toMatch(/mask every detected span/i);
    }
  });

  // The stored `responses` mode decides which replies are kept, and this page
  // has no control for it — so copy that says the text is kept, flatly, is
  // wrong for two of the three modes.
  it('qualifies the reply text by the mode in force rather than claiming it flatly', () => {
    expect(WEB_CHAT_SECTION_DESCRIPTION).toMatch(/set to keep/i);
    expect(WEB_CHAT_SECTION_DESCRIPTION).toMatch(/by default/i);
  });

  // THE PROPERTY THIS PAGE MUST NOT BLUR. Blocking, redaction and warnings on
  // what a user sends are not gated on this grant; a machine that has never
  // answered is protected exactly as before. Copy implying the user is turning
  // protection on or off is the worst thing this section could say.
  it('states that enforcement is not part of the bargain', () => {
    expect(WEB_CHAT_SECTION_DESCRIPTION).toMatch(/written down/i);
    expect(WEB_CHAT_SECTION_DESCRIPTION).toMatch(/blocking, redaction and warnings/i);
    expect(WEB_CHAT_SECTION_DESCRIPTION).toMatch(/whether or not/i);
  });

  it('does not present revocation as a recall of what is already stored', () => {
    expect(WEB_CHAT_SECTION_DESCRIPTION).toMatch(/does not erase what is already stored/i);
    // ...and does not claim the opposite anywhere.
    const all = [WEB_CHAT_SECTION_DESCRIPTION, ...WEB_CHAT_CHOICES.map((c) => c.description)].join(
      ' ',
    );
    expect(all).not.toMatch(/deletes what was recorded/i);
    expect(all).not.toMatch(/erases/i);
  });

  // An attached machine forwards what it records to the deployment it is
  // attached to, like any other activity. Copy saying it all stays on this
  // machine is false there, and that is the reader who most needs the truth.
  it('does not claim what is recorded stays on this machine', () => {
    expect(WEB_CHAT_SECTION_DESCRIPTION).toMatch(/attached/i);
    expect(WEB_CHAT_SECTION_DESCRIPTION).toMatch(/forwarded/i);
    expect(WEB_CHAT_SECTION_DESCRIPTION).not.toMatch(/never leaves this machine/i);
    expect(WEB_CHAT_SECTION_DESCRIPTION).not.toMatch(/nothing is sent anywhere/i);
  });

  // A personal device, and a machine whose credential AKA cannot read, record a
  // prompt nowhere, so a sentence saying a user's own messages are already
  // recorded is false on exactly the machines that show a withheld notice above
  // this one.
  it('says a prompt is recorded only on a machine that records one', () => {
    expect(WEB_CHAT_SECTION_DESCRIPTION).toContain(
      'Except on a personal device, or on a machine whose control-plane credential AKA cannot read, which never record them, your own messages are already recorded and this grant does not widen that;',
    );
    expect(WEB_CHAT_SECTION_DESCRIPTION).not.toContain('masked. Your own messages are already');
  });

  it('defaults to the not-granted wording, never assuming the grant', () => {
    expect(revoked?.description).toMatch(/never assumed/i);
    expect(revoked?.label).toMatch(/not granted/i);
  });

  it('keeps the revoked choice free of any claim about protection', () => {
    expect(revoked?.description).toMatch(/enforcement/i);
    expect(revoked?.description).toMatch(/unaffected/i);
  });

  it('names the raw exposure on the grant choice itself', () => {
    expect(granted?.description).toMatch(/reply text/i);
    expect(granted?.description).toMatch(/~\/\.aka/);
  });

  it('emits only the choice string — no acknowledgedAt/version leaves the form', () => {
    // The grant record is stamped by the server action; the form's save payload
    // carries the bare answer and nothing a client could forge. THREE answers,
    // because this form submits every field on every save and an untouched row
    // has to be able to say so.
    type Emitted = Parameters<WorkspaceSettingsFormViewProps['onSave']>[0]['webChatCaptureConsent'];
    expectTypeOf<Emitted>().toEqualTypeOf<'granted' | 'revoked' | 'unchanged'>();
  });
});

describe('stale web-chat grant', () => {
  const block = (version: number): WorkspaceSettings['webChatCapture'] => ({
    responses: 'with-findings',
    account: false,
    consent: { acknowledgedAt: '2026-07-30T00:00:00.000Z', version },
  });

  it('is stale only when a grant exists at another version', () => {
    expect(webChatCaptureStale(undefined)).toBe(false);
    expect(webChatCaptureStale({ responses: 'with-findings', account: false })).toBe(false);
    expect(webChatCaptureStale(block(WEB_CHAT_CAPTURE_CONSENT_VERSION))).toBe(false);
    expect(webChatCaptureStale(block(WEB_CHAT_CAPTURE_CONSENT_VERSION + 1))).toBe(true);
  });

  it('the notice says the grant no longer counts and how re-consent happens', () => {
    expect(WEB_CHAT_STALE_NOTICE).toMatch(/older version/i);
    expect(WEB_CHAT_STALE_NOTICE).toMatch(/re-consent/i);
    // It must NOT claim recording is currently being withheld — this surface
    // records the answer; it is not the thing that acts on it.
    expect(WEB_CHAT_STALE_NOTICE).not.toMatch(/paused/i);
  });

  const staleSettings: WorkspaceSettings = {
    specVersion: WORKSPACE_SETTINGS_SPEC_VERSION,
    runMode: 'standalone',
    policy: 'redact',
    historicalAccess: 'session-only',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
    webChatCapture: block(WEB_CHAT_CAPTURE_CONSENT_VERSION + 1),
  };

  // Anchored on the choice COPY, because the radios carry no value attribute —
  // selection is `checked` on the label that holds the description.
  const labelHolding = (html: string, copy: string): string => {
    const at = html.indexOf(copy);
    return html.slice(html.lastIndexOf('<label', at), at);
  };
  const grantedCopy = WEB_CHAT_CHOICES.find((c) => c.value === 'granted')?.description ?? '';
  const revokedCopy = WEB_CHAT_CHOICES.find((c) => c.value === 'revoked')?.description ?? '';

  const render = (settings: WorkspaceSettings): string =>
    renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, { settings, onSave: () => undefined, busy: false }),
    );

  it('shows the badge and an opened row, and does NOT pre-assert consent', () => {
    expect(grantedCopy).not.toBe('');
    const html = render(staleSettings);
    expect(html).toContain('data-slot="web-chat-stale-notice"');
    // Rendered is not visible: a collapsed <details> still renders its
    // children, so the notice has to sit in a row the browser has opened.
    const staleRow = html.slice(0, html.indexOf('data-slot="web-chat-stale-notice"'));
    const rowOpen = staleRow.lastIndexOf('<details');
    // Not inside a collapsed disclosure: no <details> encloses it.
    expect(rowOpen === -1 || staleRow.slice(rowOpen).includes('</details>')).toBe(true);
    expect(html).toContain(WEB_CHAT_STALE_BADGE);
    // THE FAIL-OPEN GUARD, the same one the history-sync row carries. The
    // submit handler sends whatever this row is seeded with, so a stale grant
    // seeded 'Granted' would let a user who came to change something else
    // re-consent to a widened grant by clicking Save. It reads 'Not granted'
    // until they say otherwise; the badge and notice explain why.
    expect(labelHolding(html, grantedCopy)).not.toContain('checked');
    expect(labelHolding(html, revokedCopy)).toContain('checked');
    // And the form starts clean, so an untouched Save is not even offered —
    // re-consenting is a deliberate answer, not a click on a button that was
    // already lit.
    const saveButton = /<button[^>]*>(?:[^<]*Save changes[^<]*)<\/button>/.exec(html)?.[0] ?? '';
    expect(saveButton).toContain('disabled=""');
  });

  it('a current grant reads Granted, with no badge', () => {
    // The positive control for the case above: without it, a row that always
    // badges and always seeds 'Not granted' passes it.
    const html = render({
      ...staleSettings,
      webChatCapture: block(WEB_CHAT_CAPTURE_CONSENT_VERSION),
    });
    expect(html).not.toContain('data-slot="web-chat-stale-notice"');
    expect(html).not.toContain(WEB_CHAT_STALE_BADGE);
    expect(labelHolding(html, grantedCopy)).toContain('checked');
    expect(labelHolding(html, revokedCopy)).not.toContain('checked');
  });
});

describe('body-expiry section', () => {
  const base: WorkspaceSettings = {
    specVersion: 8,
    runMode: 'standalone',
    policy: 'redact',
    historicalAccess: 'session-only',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
  };

  const render = (settings: WorkspaceSettings, managed?: ManagedContext): string =>
    renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, {
        settings,
        onSave: () => undefined,
        busy: false,
        ...(managed === undefined ? {} : { managed }),
      }),
    );

  it('offers no horizon field while expiry is off', () => {
    // A day count beside "Keep everything" is a control with no effect, which
    // reads as broken rather than as off.
    expect(render(base)).not.toContain('data-slot="retain-days"');
  });

  it('offers the horizon, seeded from the setting, once expiry is on', () => {
    const html = render({ ...base, bodyRetention: { enabled: true, retainDays: 7 } });
    expect(html).toContain('data-slot="retain-days"');
    expect(html).toContain('value="7"');
  });

  it('renders 30 as the shipped default', () => {
    // The number a machine carries before anyone opens this page.
    const html = render({ ...base, bodyRetention: { enabled: true, retainDays: 30 } });
    expect(html).toContain('value="30"');
  });

  it('bounds the input at the range the schema enforces', () => {
    const html = render({ ...base, bodyRetention: { enabled: true, retainDays: 30 } });
    expect(html).toContain(`min="${String(RETAIN_DAYS_MIN)}"`);
    expect(html).toContain(`max="${String(RETAIN_DAYS_MAX)}"`);
  });

  it('disables the horizon when an administrator has pinned it', () => {
    const html = render(
      { ...base, bodyRetention: { enabled: true, retainDays: 14 } },
      { present: true, lockedFields: ['bodyRetention'] },
    );
    // The choice group is disabled by the row's fieldset; the number input sits
    // outside it and has to carry its own.
    //
    // Matched as the ATTRIBUTE, never as the bare word: the input's own
    // className carries `disabled:opacity-50`, so `toContain('disabled')` is
    // satisfied by the styling whether or not the control is actually locked —
    // which is how this assertion first went green with the lock deleted.
    const field = html.slice(html.indexOf('data-slot="retain-days"'));
    expect(field.slice(0, field.indexOf('</div>'))).toContain('disabled=""');
  });
});

// The view declares no width, because the host owns the settings column. That
// is a property of the SOURCE rather than of any render: the cap it replaced
// was inert against the page's equal one, so re-adding it changes no markup and
// no assertion in this file — verified by putting `max-w-3xl` back and watching
// all 749 cases here and all 1081 in web-ui stay green.
//
// Same shape as the sheet panel's default (packages/ui-kit/test/sheet.test.ts):
// something a caller inherits by the component saying nothing, which no
// rendering test can see it stop saying. Reading page source for a claim
// nothing else observes has precedent here — web-ui's settings-page-head suite
// does it.
//
// What makes the cap worth forbidding rather than merely noting: it binds only
// when the host is WIDER (a block flex root resolves `width: auto` against its
// parent, so it cannot lose to a narrower one), and then it pins the form while
// siblings outside this element follow the host — which is the 768-against-1129
// divergence the page was fixed for.
describe('WorkspaceSettingsFormView width ownership', () => {
  const VIEW_SOURCE = readFileSync(
    fileURLToPath(new URL('../../src/settings/WorkspaceSettingsFormView.tsx', import.meta.url)),
    'utf8',
  );

  /** The className on the view's own root element. */
  function rootClassName(): string {
    const start = VIEW_SOURCE.indexOf('export function WorkspaceSettingsFormView(');
    if (start === -1)
      throw new Error('no `export function WorkspaceSettingsFormView(` in the view');
    const match = /<div className="([^"]*)"/.exec(VIEW_SOURCE.slice(start));
    if (match?.[1] === undefined) throw new Error('no root `<div className="…">` after the export');
    return match[1];
  }

  it('declares no width on its root — the host supplies the column', () => {
    expect(rootClassName()).not.toMatch(/\b(?:max-w|min-w|w)-/);
  });

  it('reads the ROOT, not an inner element that legitimately sets a width', () => {
    // Without this the pin is only as good as the locator: an inner element
    // carrying `w-24` (the retain-days field) would satisfy the assertion above
    // in the reverse direction — it would fail — but a locator that drifted to
    // some OTHER inner element with no width would pass it vacuously forever.
    expect(VIEW_SOURCE).toMatch(/\bw-24\b/); // the decoy is really in this file
    expect(rootClassName()).not.toContain('w-24');
    expect(rootClassName()).toContain('flex-col'); // and the root is what we got
  });
});

describe('web-chat row on a machine that records nothing from a web chat', () => {
  const settingsWith = (granted: boolean): WorkspaceSettings => ({
    specVersion: WORKSPACE_SETTINGS_SPEC_VERSION,
    runMode: 'standalone',
    policy: 'redact',
    historicalAccess: 'session-only',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
    ...(granted
      ? {
          webChatCapture: {
            responses: 'with-findings',
            account: false,
            consent: {
              acknowledgedAt: '2026-07-30T00:00:00.000Z',
              version: WEB_CHAT_CAPTURE_CONSENT_VERSION,
            },
          },
        }
      : {}),
  });

  const render = (props: Partial<WorkspaceSettingsFormViewProps>, granted = true): string =>
    renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, {
        settings: settingsWith(granted),
        onSave: () => undefined,
        ...props,
      }),
    );

  it('says why, and marks a grant that is not in force, on a personal device', () => {
    const html = render({ webChatWithheld: 'personal-device' });
    expect(html).toContain('data-slot="web-chat-withheld-notice"');
    expect(html).toContain(WEB_CHAT_WITHHELD_NOTICES['personal-device']);
    expect(html).toContain(WEB_CHAT_WITHHELD_BADGES['personal-device']);
  });

  it('words an unreadable attachment as its own reason', () => {
    const html = render({ webChatWithheld: 'unreadable-attachment' });
    expect(html).toContain(WEB_CHAT_WITHHELD_NOTICES['unreadable-attachment']);
    expect(html).toContain(WEB_CHAT_WITHHELD_BADGES['unreadable-attachment']);
  });

  it('says a personal device still records in an enrolled account, and never a typed prompt', () => {
    const notice = WEB_CHAT_WITHHELD_NOTICES['personal-device'];
    expect(notice).toContain('`aka enroll --account`');
    expect(notice).toMatch(/prompts you type are not recorded/i);
    expect(WEB_CHAT_WITHHELD_BADGES['personal-device']).not.toBe(
      WEB_CHAT_WITHHELD_BADGES['unreadable-attachment'],
    );
  });

  it('carries no badge when there is no grant to contradict', () => {
    const html = render({ webChatWithheld: 'personal-device' }, false);
    expect(html).toContain(WEB_CHAT_WITHHELD_NOTICES['personal-device']);
    expect(html).not.toContain(WEB_CHAT_WITHHELD_BADGES['personal-device']);
  });

  it('says nothing more than the grant on a machine that records', () => {
    // The control: the same granted row, unwithheld.
    const html = render({});
    expect(html).not.toContain('data-slot="web-chat-withheld-notice"');
    for (const badge of Object.values(WEB_CHAT_WITHHELD_BADGES)) expect(html).not.toContain(badge);
  });

  it('keeps enforcement out of what is withheld', () => {
    for (const notice of Object.values(WEB_CHAT_WITHHELD_NOTICES)) {
      expect(notice).toMatch(/still blocked, redacted or warned on/i);
    }
  });
});

describe('the web chat account grant row', () => {
  const base = (webChatCapture?: WorkspaceSettings['webChatCapture']): WorkspaceSettings => ({
    specVersion: 3,
    runMode: 'standalone',
    policy: 'redact',
    historicalAccess: 'session-only',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
    ...(webChatCapture === undefined ? {} : { webChatCapture }),
  });
  // `null` is a machine whose mode the host did not report.
  const render = (
    settings: WorkspaceSettings,
    attachmentMode: 'scoped' | 'machine' | null = 'scoped',
  ): string =>
    renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, {
        settings,
        onSave: () => undefined,
        ...(attachmentMode === null ? {} : { attachmentMode }),
      }),
    );
  // Anchored on the choice copy, as the capture row's cases are: the radios
  // carry no value attribute.
  const checked = (html: string, value: 'granted' | 'revoked'): boolean => {
    const copy = WEB_CHAT_ACCOUNT_CHOICES.find((choice) => choice.value === value)?.description;
    if (copy === undefined) throw new Error(`no ${value} choice`);
    const at = html.indexOf(copy);
    return html.slice(html.lastIndexOf('<label', at), at).includes('checked');
  };

  it('renders its own row, with the disclosure, on a personal device', () => {
    const html = render(base());
    expect(html).toContain('name="webChatAccountConsent"');
    expect(html).toContain('data-slot="web-chat-account-disclosure"');
    expect(html).toContain(WEB_CHAT_ACCOUNT_SECTION_DESCRIPTION.slice(0, 60));
  });

  // Enrolling is a personal device's, so another machine is not offered a grant
  // whose only use is enrolling, and its page never names the enroll verb.
  it('is not offered on another machine with no grant', () => {
    for (const mode of ['machine', null] as const) {
      const html = render(base(), mode);
      expect(html).not.toContain('name="webChatAccountConsent"');
      expect(html).not.toContain('aka enroll');
    }
  });

  it('is still shown wherever the grant is on, so it can be revoked', () => {
    const html = render(
      base({
        responses: 'with-findings',
        account: true,
        accountConsent: {
          acknowledgedAt: '2026-07-30T00:00:00.000Z',
          version: WEB_CHAT_ACCOUNT_CONSENT_VERSION,
        },
      }),
      'machine',
    );
    expect(html).toContain('name="webChatAccountConsent"');
  });

  it('names exactly what it records, and what it does not', () => {
    expect(WEB_CHAT_ACCOUNT_SECTION_DESCRIPTION).toMatch(/organization id/);
    expect(WEB_CHAT_ACCOUNT_SECTION_DESCRIPTION).toMatch(/first and last seen/);
    expect(WEB_CHAT_ACCOUNT_SECTION_DESCRIPTION).toMatch(/nothing from the chat/i);
    expect(WEB_CHAT_ACCOUNT_SECTION_DESCRIPTION).toMatch(/never sent anywhere/i);
    expect(WEB_CHAT_ACCOUNT_SECTION_DESCRIPTION).toMatch(/does not turn web chat capture on/i);
    expect(WEB_CHAT_ACCOUNT_SECTION_DESCRIPTION).toMatch(/deletes the record/i);
    expect(WEB_CHAT_ACCOUNT_CHOICES.map((choice) => choice.value)).toEqual(['revoked', 'granted']);
  });

  it('seeds from validity, independently of the capture grant', () => {
    const capture = {
      acknowledgedAt: '2026-07-30T00:00:00.000Z',
      version: WEB_CHAT_CAPTURE_CONSENT_VERSION,
    };
    const accountConsent = {
      acknowledgedAt: '2026-07-30T00:00:00.000Z',
      version: WEB_CHAT_ACCOUNT_CONSENT_VERSION,
    };
    const capturedOnly = render(
      base({ responses: 'with-findings', account: false, consent: capture }),
    );
    const accountOnly = render(base({ responses: 'with-findings', account: true, accountConsent }));
    // A switch on beside no grant, or a grant beside the switch off, is not granted.
    const switchOnly = render(base({ responses: 'with-findings', account: true }));
    expect(checked(capturedOnly, 'revoked')).toBe(true);
    expect(checked(accountOnly, 'granted')).toBe(true);
    expect(checked(switchOnly, 'revoked')).toBe(true);
  });

  it('emits only the choice string', () => {
    type Emitted = Parameters<WorkspaceSettingsFormViewProps['onSave']>[0]['webChatAccountConsent'];
    expectTypeOf<Emitted>().toEqualTypeOf<'granted' | 'revoked' | 'unchanged'>();
  });
});

describe('work subscriptions on a personal device', () => {
  const standaloneSettings: WorkspaceSettings = {
    specVersion: 1,
    runMode: 'standalone',
    policy: 'redact',
    historicalAccess: 'session-only',
    dataSharesInPlace: true,
    vaultKeyCustody: 'file',
    vaultInlineReveal: 'masked',
    redactFallback: 'warn',
    bodyRetention: { enabled: false, retainDays: 30 },
    coworkImport: 'on',
  };
  const attachedSettings: WorkspaceSettings = {
    ...standaloneSettings,
    runMode: 'attached',
    controlPlane: {
      endpoint: 'https://plane.example.com',
      label: 'Acme Prod',
      attachedAt: '2026-02-02T00:00:00.000Z',
    },
  };
  const page = (props: Partial<Parameters<typeof WorkspaceSettingsFormView>[0]>): string =>
    renderToStaticMarkup(
      createElement(WorkspaceSettingsFormView, {
        settings: attachedSettings,
        onSave: () => undefined,
        ...props,
      }),
    );

  it('names the sessions it also sends, and the opt-out, on an attached personal device', () => {
    const html = page({ onDetach: () => undefined, attachmentMode: 'scoped' });
    expect(html).toContain('Claude Code sessions signed in to a work subscription');
    expect(html).toContain('new Codex sessions signed in with ChatGPT to a work subscription');
    expect(html).not.toContain('of your organization');
    expect(html).toContain('aka unenroll --work-subscriptions');
  });

  it('names neither on a machine-wide attachment', () => {
    const html = page({ onDetach: () => undefined, attachmentMode: 'machine' });
    expect(html).not.toContain('work subscription');
    expect(html).not.toContain('--work-subscriptions');
  });

  it('names the opt-out where a first attach is chosen', () => {
    const html = page({ settings: standaloneSettings, onAttach: () => undefined });
    expect(html).toContain('aka unenroll --work-subscriptions');
    expect(html).toContain(
      '(Claude Team or Enterprise, ChatGPT Business, Team, Enterprise or Edu)',
    );
  });
});
