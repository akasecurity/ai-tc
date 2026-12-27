import { readFileSync } from 'node:fs';

import { TriageHit } from '@akasecurity/schema';
import { describe, expect, it } from 'vitest';

const setupMd = readFileSync(new URL('../commands/setup.md', import.meta.url), 'utf8');

// The 0.4b adjust fork's own section — from its heading up to (not including) the
// next '## 5' heading. Slicing here (rather than to EOF) keeps the fork-scoped
// guards off the identical step-5 confirm spine, which exists independently of
// this branch; a full-file slice would fold step 5 in and let a fork guard pass
// on step 5 alone.
const forkHeading = '## 4b. Adjust a category';
const forkStart = setupMd.indexOf(forkHeading);
const forkEnd = setupMd.indexOf('\n## 5', forkStart);
const forkSection = setupMd.slice(forkStart, forkEnd === -1 ? undefined : forkEnd);

// The prompt-authored 0.3 scan-offer copy lives in commands/setup.md, so a
// regression is otherwise only visible in the manual walkthrough. These guards
// pin the verbatim strings the wizard shows at the scan offer — including the
// privacy-critical disclosure that the scan sends raw, unmasked values to the
// model API via the `claude` CLI, which must be stated before consent.
describe('setup.md 0.3 scan-offer copy', () => {
  it('carries the scan-offer question verbatim', () => {
    expect(setupMd).toContain(
      "I'll scan Claude's recent work — transcripts, temp files, agent memory — and send what I find to the model to rate it, so I can tune what I bring you next.",
    );
  });

  it('carries the Yes-option subtitle verbatim', () => {
    expect(setupMd).toContain(
      'scan my real work here; raw findings go to the model to be rated, then tune what you bring me',
    );
  });

  it('carries the Not-now-option subtitle verbatim', () => {
    expect(setupMd).toContain("start light and I'll learn as we go");
  });

  // Whitespace-normalized so these assertions are not coupled to prose line wrapping.
  const flat = setupMd.replace(/\s+/g, ' ');

  // Step 1's own section, sliced the way forkSection and step3 are, for the same
  // reason: the point of this disclosure is that it appears BEFORE the step-1
  // picker, and a whole-file assertion proves only that the sentence exists
  // somewhere in the document. Moving it to step 3 — or to the end of the file —
  // leaves a full-file guard green while the property it names is gone.
  //
  // POSITIVE claims about step-1 copy assert on this slice. NEGATIVE ones stay on
  // `flat`: a retired phrase must be absent from the WHOLE document, not merely
  // from this section, so scoping those would weaken them.
  const step1Start = setupMd.indexOf('## 1. Offer the retroactive scan');
  const step1End = setupMd.indexOf('\n## 2', step1Start);
  const step1 = setupMd
    .slice(step1Start, step1End === -1 ? undefined : step1End)
    .replace(/\s+/g, ' ');

  it('discloses the model-API egress plainly', () => {
    expect(step1).toContain(
      'sends the raw, unmasked values — including any secrets — to the model API through the `claude` CLI',
    );
    expect(step1).toContain('A copy of each value leaves the machine');
    expect(step1).toContain('Do not present the picker until you have said this');
  });

  // What crosses is the minimized payload, not just the matched secret: rawMatch
  // and a ±120-char window of the surrounding transcript (history/scan.ts).
  // toJudgePayload drops filePath before egress, so copy that still names the
  // file path overstates the payload — pin that it is gone, not present.
  it('names the whole payload, not just the secret', () => {
    expect(step1).toContain(
      'about 120 characters of the surrounding transcript text on either side',
    );
    expect(flat).not.toContain('the path of the transcript file it came from');
  });

  it('does not present revocation as a recall of what was already sent', () => {
    expect(step1).toContain('it cannot recall anything already sent');
  });

  // Step 1's picker grants the historical READ. Sending what that read found is
  // the distinct model-judge grant collected in step 3, and the judge refuses to
  // run without it. This copy used to say the historical consent's scope
  // "includes the model-API judgment" — true while one grant covered both, false
  // once the judge got its own gate. A user told that Yes here authorizes the
  // send believes they have given a consent the product still means to ask for.
  it('scopes the step-1 grant to reading, not to the send', () => {
    expect(step1).toContain('This picker grants the historical read, not the model-API egress');
    expect(step1).toContain('does not authorize sending anything to the model API');
    expect(flat).not.toContain('which includes the model-API judgment');
  });

  // Two grants, two controls. Pointing a user who wants the send stopped at
  // Historical access alone sends them to a toggle that does not stop it.
  it('names both revocation controls, not only historical access', () => {
    expect(step1).toContain('Settings → Historical access');
    expect(step1).toContain('Settings → Model-judge consent');
  });

  // The transcripts the values were read out of are untouched by the scan — the
  // earlier "not kept on the machine" phrasing read as a cleanup promise.
  it('does not imply the scan removes the values from disk', () => {
    expect(step1).toContain('The transcripts those values came from stay on disk untouched');
    expect(flat).not.toContain('not kept on the machine');
  });

  // AC: the disclosure must be visible BEFORE consent is given. Presence alone
  // would still pass if the paragraph were moved below the option list, so
  // assert the actual ordering against the picker's own copy.
  it('places the disclosure ahead of the consent picker', () => {
    const disclosureAt = step1.indexOf('sends the raw, unmasked values');
    const questionAt = step1.indexOf("Want me to look over what Claude's been up to?");
    const yesOptionAt = step1.indexOf('scan my real work here');

    expect(disclosureAt).toBeGreaterThan(-1);
    expect(questionAt).toBeGreaterThan(disclosureAt);
    expect(yesOptionAt).toBeGreaterThan(disclosureAt);
  });
});

// The step-3 model-judge consent gate is prompt-authored orchestration in
// commands/setup.md: a DISTINCT opt-in, separate from the step-1 historical ask,
// collected BEFORE the judging pipe. These guards pin the disclosure copy, the
// picker options, and the consent/decline routing so a regression fails CI rather
// than only the manual walkthrough.
describe('setup.md step-3 model-judge consent gate', () => {
  // The gate's own section — from the step-3 heading up to (not including) the
  // next '## 4' heading — so the routing guards below stay scoped to step 3.
  const step3Start = setupMd.indexOf('## 3. Run the evidence triage');
  const step3End = setupMd.indexOf('\n## 4', step3Start);
  const step3 = setupMd.slice(step3Start, step3End === -1 ? undefined : step3End);

  it('discloses that rawMatch plus a masked context window is sent, and filePath is not', () => {
    expect(step3).toContain('`rawMatch`');
    expect(step3).toContain('**masked**');
    expect(step3).toContain('**`filePath` is not sent**');
  });

  // maskText masks the secrets AKA's rules DETECT in the context window; other
  // text in that window still crosses. A blanket "the context is masked" would
  // promise more than the engine delivers, so the copy must scope the claim.
  it('scopes the masking claim to detected secrets, not the whole window', () => {
    expect(step3).toContain('secrets detected in that context window are **masked**');
    expect(step3).toContain('ordinary text in that window travels as-is');
  });

  // This grant sends data off the machine. Step 1's historical picker (the more
  // conservative consent) marks neither option recommended; steering on this one
  // would be both inconsistent and a nudge on the more sensitive of the two.
  it('presents the consent options flat, with neither marked recommended', () => {
    expect(step3).not.toContain('_(recommended)_');
  });

  // Declining skips this run; it does not clear a grant recorded earlier. Saying
  // otherwise (or saying nothing) leaves the user believing "no" revoked it.
  // Whitespace-normalized so the assertion is not coupled to prose line wrapping.
  it('states that declining does not withdraw an earlier grant', () => {
    const flatStep3 = step3.replace(/\s+/g, ' ');
    expect(flatStep3).toContain('does **not** withdraw a grant made earlier');
    expect(flatStep3).toContain('revoked under **Settings → Model-judge consent**');
  });

  it('names it a distinct egress, separate from the historical-read consent', () => {
    expect(step3).toContain('separate egress');
    expect(step3).toContain('its own explicit grant');
  });

  // toJudgePayload sends eight fields, not two: rawMatch and context plus the
  // ruleId/category/severity/maskedMatch/confidence/id labels (judge.test.ts pins
  // the exact key set against TriageHit.shape). Copy that stops at "the value and
  // its context" and then closes with an absolute — "nothing else crosses" —
  // understates the payload in the reassuring direction, which is the same defect
  // this disclosure exists to correct, one level down. The enumeration is what
  // makes the absolute true, so pin the enumeration.
  it('names the non-sensitive labels that ride along with the value', () => {
    const flatStep3 = step3.replace(/\s+/g, ' ');
    expect(flatStep3).toContain(
      'rule id, category, severity, the masked value, the confidence score',
    );
  });

  // CONTEXT_RADIUS is applied to BOTH ends of the match span (history/scan.ts),
  // so the window is roughly 240 characters, not 120. This is the picker that
  // authorizes the send, so a bare number without "either side" halves the
  // payload on the surface where it matters most. Pin the qualifier, not the
  // digits — /120 characters/ alone would stay green through the halving.
  it('sizes the context window on both sides, not just one', () => {
    const flatStep3 = step3.replace(/\s+/g, ' ');
    expect(flatStep3).toContain(
      '120 characters of the surrounding transcript text on either side of it',
    );
  });

  // Derived from the schema rather than pinned to a phrase. `toJudgePayload` is
  // disclosed-by-default — `{ ...hit }` minus three deletes — so a new TriageHit
  // field crosses to the model API with no code edit at all. The only other
  // exhaustiveness guard is judge.test.ts's classification case, and silencing
  // that is a one-line append to its DISCLOSED list, after which no copy
  // assertion moves. This table makes a widened payload red on the consent
  // surface until the surface names it, which is what CLAUDE.md §4 promises.
  //
  // Copied per suite rather than shared: these surfaces sit behind different
  // package walls and word the same field differently, the same reason
  // expectNoEchoOf is copied rather than imported (conventions/testing.md).
  const STEP3_DISCLOSURE: Record<keyof typeof TriageHit.shape, RegExp | null> = {
    rawMatch: /rawMatch|raw detected value/i,
    context: /transcript text on either side/i,
    ruleId: /rule id/i,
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

  it('classifies every TriageHit field as named-in-the-disclosure or dropped', () => {
    expect(Object.keys(STEP3_DISCLOSURE).sort()).toEqual(Object.keys(TriageHit.shape).sort());
  });

  it.each(Object.entries(STEP3_DISCLOSURE).filter((e): e is [string, RegExp] => e[1] !== null))(
    'names the disclosed field %s',
    (_field, pattern) => {
      expect(step3.replace(/\s+/g, ' ')).toMatch(pattern);
    },
  );

  // judgeEnv deliberately keeps the user's auth so the subprocess can reach the
  // API, which makes the request attributable to their own account — a fact worth
  // stating outright next to "a copy leaves the machine".
  it('states the request is made under the user own credentials', () => {
    expect(step3.replace(/\s+/g, ' ')).toContain('signs in as you');
  });

  // "Not now" implies a deferral that never comes and reads as if it withdrew
  // the grant; the decline is a standing "keep it local" for this run.
  it('carries the consent picker question and both option labels verbatim', () => {
    expect(step3).toContain('Send findings to the model to sort real leaks from noise?');
    expect(step3).toContain('Yes, send them');
    expect(step3).toContain('No, keep it local');
    expect(step3).not.toContain('Not now');
  });

  it('records consent via onboard.js --model-judge-consent on the Yes path, before the pipe', () => {
    const consentIdx = step3.indexOf('onboard.js" --model-judge-consent');
    const pipeIdx = step3.indexOf('backfill.js" --triage | node');
    expect(consentIdx).toBeGreaterThanOrEqual(0);
    expect(pipeIdx).toBeGreaterThanOrEqual(0);
    // Consent is recorded before the judging pipe runs.
    expect(consentIdx).toBeLessThan(pipeIdx);
  });

  it('falls back to the severity floor and skips judging on the decline', () => {
    expect(step3).toContain('If the user chose "No, keep it local"');
    expect(step3).toContain('onboard.js" --floor');
    expect(step3).toContain('do **not** run the pipe');
  });
});

// The 0.3b Not-now branch is prompt-authored orchestration in commands/setup.md:
// on 'Not now' the wizard runs start-light.js, adjusts via AskUserQuestion, writes
// the chosen posture, and rejoins the spine at the applying frame. These guards pin
// the routing so the interim graceful-termination scaffolding can't silently return.
describe('setup.md 0.3b Not-now start-light branch', () => {
  it('routes to the start-light script rather than terminating', () => {
    expect(setupMd).toContain('scripts/start-light.js');
    expect(setupMd).not.toContain('is not built yet');
  });

  it('names the start-light card heading the wizard reproduces verbatim', () => {
    expect(setupMd).toContain('● Starting light — your detection categories');
  });

  it('writes the chosen posture via --floor for defaults or --posture for adjustments', () => {
    expect(setupMd).toContain('scripts/onboard.js" --floor');
    expect(setupMd).toContain('scripts/onboard.js" --posture');
  });

  it('takes zero historical access on the Not-now path', () => {
    expect(setupMd).toContain('zero historical access');
  });
});

// The 0.4b Yes-path adjust reroute is prompt-authored orchestration in
// commands/setup.md: from the calibrated-result confirm the user can fork into
// the adjust table and rejoin the applying-frame spine carrying the adjusted
// posture. These guards pin the fork so it can't silently regress to a
// 'Yes, apply'-only confirm.
describe('setup.md 0.4b adjust reroute branch', () => {
  it('adds the adjust option to the confirm instead of deferring it', () => {
    // The load-bearing new option — the confirm now offers both.
    expect(setupMd).toContain('Yes, apply');
    expect(setupMd).toContain('Adjust a category');
    expect(setupMd).not.toContain('arrives in a follow-up');
  });

  it('renders the 0.4b adjust-confirm table via the start-light --adjust-confirm emission, keyed on the calibrated recommended base', () => {
    // The recommended column is the calibrated recommended posture, not the floor —
    // pin --recommended to the start-light emission (--posture also appears on the
    // onboard overlay below, so it is asserted on this exact command line).
    expect(forkSection).toContain(
      "scripts/start-light.js\" --adjust-confirm --recommended '<recommended-json>' --posture",
    );
  });

  it('carries the save options verbatim', () => {
    expect(forkSection).toContain('Save adjusted — N changed, M as recommended');
    expect(forkSection).toContain('Back to recommended');
  });

  it('rejoins the unchanged confirm spine within the fork, then overlays the changed packs after it', () => {
    const spineIdx = forkSection.indexOf('apply-suppressions.js" --confirmed --plan');
    const overlayIdx = forkSection.indexOf('onboard.js" --posture');
    expect(spineIdx).toBeGreaterThanOrEqual(0);
    expect(overlayIdx).toBeGreaterThanOrEqual(0);
    // Ordering matters: the confirm spine must dismiss/fill-gap and write the
    // recommended base before the changed-packs overlay runs, or evidence-backed
    // packs regress. The overlay must come after the spine, never before.
    expect(overlayIdx).toBeGreaterThan(spineIdx);
  });
});

// The 0.4b adjust fork rejoins the spine at the applying frame (0.5) with its own
// full-8-pack confirmation prose in commands/setup.md — distinct from the step-5
// spine's generic '✓ Set all K detection categories'. Freeze that fork-specific
// rejoin copy so a voice regression fails CI, not only the manual walkthrough.
// Scope is the branch frames only; frame 0.6 and the Yes-take-a-look spine copy
// (frames 0.1–0.6) are baselined elsewhere and are not re-frozen here.
//
// The rest of the branch-frame voice baseline is already covered and is not
// duplicated here: the 0.3b start-light heading ('● Starting light — your
// detection categories'), the 0.4b 'Adjust a category' option, and the
// save-option copy are frozen verbatim by the 0.3b/0.4b branch blocks above.
// Strings that live in a rendered card rather than setup.md prose — the
// start-light heading, the 'Re-tune anytime with /aka:setup or the dashboard'
// re-tune hint, and the confirm table's 'CATEGORY │ RECOMMENDED │ YOURS' header
// (rendered uppercase, space-aligned; the lowercase '│'-framed phrase is only
// prose narration of it) — are guarded against real stdout by
// start-light.test.ts, so this guard stays on the setup.md-prose surface.
describe('setup.md branch-frame voice baseline (0.4b → 0.5 rejoin)', () => {
  it('rejoins the applying frame (0.5) with the full-8-pack tuned/dismissed prose', () => {
    // Command-line templating carve-out: assert only the stable applying-frame
    // prose, never the 'Ready: …' command names the registry templates over the
    // actually-registered command set. Asserted within the fork section so it is
    // the fork's own '✓ Set all 8 detection categories' applying frame, not the
    // step-5 spine's generic '✓ Set all K detection categories'.
    expect(forkSection).toContain('✓ Set all 8 detection categories · set aside N routine results');
  });
});

// Frame 0.6's "Review leaked keys" branch is prompt-authored orchestration.
// The offer itself was already wired, but choosing it must actually run the
// secret-leak remediation chain rather than dead-ending. These guards pin the
// routing so it can't silently regress back to an unwired option.
describe('setup.md frame-0.6 "Review leaked keys" branch', () => {
  it("routes to the remediation entry's present and route modes rather than leaving the option unwired", () => {
    expect(setupMd).toContain('scripts/remediate.js');
    expect(setupMd).toContain('scripts/remediate.js" --option');
  });

  it('feeds the entry the calibration frame block captured in step 3, not a fresh scan', () => {
    expect(setupMd).toContain("Also **retain the block's full text verbatim**");
    expect(setupMd).toContain('captured in step 3, verbatim');
  });

  it('offers exactly the four remediation-decision options in stable order, each mapped to its --option id', () => {
    const idx = setupMd.indexOf('If they choose "Review leaked keys"');
    expect(idx).toBeGreaterThanOrEqual(0);
    const section = setupMd.slice(idx, setupMd.indexOf('\n## 7', idx));
    expect(section).toContain('**Redact + rotation checklist** (`redact-rotation-checklist`)');
    expect(section).toContain('**Redact only** (`redact-only`)');
    expect(section).toContain("**Set 'secret' to redact** (`set-secret-redact`)");
    expect(section).toContain('**Leave** (`leave`)');
  });

  it('instructs showing the FULL remediation-decision layout — count line, table, recommendation and chaining lines — not just the table', () => {
    const idx = setupMd.indexOf('If they choose "Review leaked keys"');
    expect(idx).toBeGreaterThanOrEqual(0);
    const section = setupMd.slice(idx, setupMd.indexOf('\n## 7', idx));
    // The count line, table, and the recommendation + chaining lines are all
    // named as parts the agent must reproduce to the user verbatim — so the
    // rendered decision is shown whole, never narrowed to the finding table.
    expect(section).toContain('the templated count line');
    expect(section).toContain('recommendation line');
    expect(section).toContain('chaining line');
    expect(section.replace(/\s+/g, ' ')).toContain(
      'do not drop the recommendation or chaining lines',
    );
  });

  it('composes with, and never replaces, the Open dashboard / Not now handoff', () => {
    expect(setupMd).toContain(
      'This composes with —\n  never replaces — the dashboard handoff below, so both stay reachable.',
    );
  });

  it('follows a redact choice with the standing-posture question, offering exactly the four palette options mapped to --posture levels', () => {
    const idx = setupMd.indexOf('If they choose "Review leaked keys"');
    expect(idx).toBeGreaterThanOrEqual(0);
    const section = setupMd.slice(idx, setupMd.indexOf('\n## 7', idx));
    expect(section).toContain('If they chose "Redact + rotation checklist" or "Redact only"');
    expect(section).toContain("Set the 'secret' detection level");
    const redact = section.indexOf('**Redact** (`redact`)');
    const warn = section.indexOf('**Warn** (`warn`)');
    const block = section.indexOf('**Block** (`block`)');
    const monitor = section.indexOf('**Monitor** (`monitor`)');
    // The palette appears in the standing order Redact -> Warn -> Block -> Monitor.
    expect(redact).toBeGreaterThanOrEqual(0);
    expect(warn).toBeGreaterThan(redact);
    expect(block).toBeGreaterThan(warn);
    expect(monitor).toBeGreaterThan(block);
  });

  it('runs the route ONCE for a redact choice, carrying both --option and --posture, never re-running the redact route', () => {
    const idx = setupMd.indexOf('If they choose "Review leaked keys"');
    const section = setupMd.slice(idx, setupMd.indexOf('\n## 7', idx));
    expect(section).toContain('scripts/remediate.js" --option <id> --posture <level>');
    expect(section).toContain('Never run the route a second time for this choice');
    // The redact route is invoked exactly once — a second invocation would strike
    // already-redacted keys and corrupt the count.
    const invocations = section.split('--option <id> --posture <level>').length - 1;
    expect(invocations).toBe(1);
  });

  it("routes 'Set 'secret' to redact' and 'Leave' unchanged — no standing-posture follow-up, no --posture", () => {
    const idx = setupMd.indexOf('If they choose "Review leaked keys"');
    const section = setupMd.slice(idx, setupMd.indexOf('\n## 7', idx));
    expect(section).toContain('If they chose "Set \'secret\' to redact" or "Leave"');
    expect(section).toContain("scripts/remediate.js\" --option <id> <<'AKA_FRAME'");
  });
});

// Task 9: the prompt states the relay contract once, up front, rather than
// leaving a skimming model to infer AKA_SHOW handling per step. These guards
// pin the contract's verbatim invariant strings and the step-7 double-ask trim.
describe('setup.md execution contract', () => {
  it('states the one-sentence relay rule for AKA_SHOW regions', () => {
    expect(setupMd).toContain('relay every AKA_SHOW region verbatim');
  });
  it('forbids ad-libbed confirmations', () => {
    expect(setupMd).toContain('write a confirmation or acknowledgement the wizard did not emit');
  });
  it('requires each step’s SHOW regions before advancing', () => {
    expect(setupMd).toContain('must be relayed before you advance');
  });
  it('states one picker per decision', () => {
    expect(setupMd).toContain('picker per decision');
  });
  it('step 7 has a single install gate (no second permission picker)', () => {
    // The old double-ask phrasing must be gone.
    expect(setupMd).not.toContain('Ask permission before running it, warmly');
  });
});

// The redact-fallback disclosure this plugin adds. Guarded here because the
// Antigravity sibling's wording is pinned by its own suite and these two were
// not, so this paragraph could go stale with nothing red — which is how it
// came to claim an MCP leaf keeps true redaction while the same change made
// every MCP leaf unrewritable.
describe('setup.md redact-fallback disclosure', () => {
  const section = setupMd.slice(setupMd.indexOf('## Known limitations'));
  const flat = section.replace(/\s+/g, ' ');

  it('names the class, the default and the way back', () => {
    expect(flat).toMatch(/redact policy cannot mask text that EXECUTES/i);
    expect(flat).toMatch(/redact fallback/i);
    // The default and its consequence together: "warn" alone would leave a
    // reader thinking something was withheld.
    expect(flat).toMatch(/ships as \*\*warn\*\*/i);
    expect(flat).toMatch(/with the value unmasked/i);
    expect(flat).toMatch(/Set it to \*\*block\*\*/i);
  });

  it('puts an MCP payload leaf in the EXECUTABLE class, not the masked one', () => {
    // `mcpFields` marks every string leaf executable — the schema is the
    // server's, so a leaf could be a body, a query or a command — and the hook
    // captures it `rewritable: false`. So it can neither be masked in place nor
    // reach the vault tokenizer, and copy listing it beside `Write`/`Edit` as
    // keeping true redaction would describe coverage this plugin does not have,
    // on the one surface the wizard reads aloud when asked why.
    expect(flat).toMatch(/MCP payload leaf is in the same class/i);

    const dataFields = /Data fields are unaffected[^.]*\./i.exec(flat)?.[0];
    expect(dataFields).toBeDefined();
    expect(dataFields).not.toMatch(/MCP/i);
  });
});

describe('the false positives the confirm step suppresses', () => {
  const doc = setupMd.replace(/\s+/g, ' ');

  it('says they are suppressed for 30 days before asking to apply', () => {
    const said = doc.indexOf('above **for 30 days**');
    expect(said).toBeGreaterThan(-1);
    expect(said).toBeLessThan(doc.indexOf('Want me to apply this?'));
    expect(doc).toContain('positives above for 30 days."');
  });

  it('offers no duration that no script can store', () => {
    expect(doc).not.toContain('Make an exception for');
    expect(doc).not.toMatch(/\*\*(Once|Temporary|Permanent)\*\*/);
  });
});

describe('a user who says a masked value is a real secret', () => {
  it('still gets the counts that offer the leaked-key review', () => {
    const doc = readFileSync(new URL('../commands/setup.md', import.meta.url), 'utf8');
    const start = doc.indexOf('real secret, do **not** apply');
    expect(start).toBeGreaterThan(-1);
    const branch = doc.slice(start, doc.indexOf('\n\n', start));
    expect(branch).toContain('`--surfaced` and `--live-keys`');
    expect(branch).not.toContain('no `--surfaced`');
  });
});
