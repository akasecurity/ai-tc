# Steps 4, 4b and 5: show the result, confirm, write

## 4. Show the calibrated result and get explicit confirmation — before any write

The preview output is raw-free. Lead with the **calibrated-result card** it
printed and show it in full:

1. **The calibrated headline.** The `I went through Antigravity's recent work — N
detections, M results worth a look.` line — every count templated over the
   real scan (surfaced findings are the `M results` worth a look; the rest are
   routine noise a plain scanner would have screamed about). Show it verbatim;
   never substitute a demo number.
2. **The recommended posture.** The condensed one-row-per-pack recommended view
   the card printed — the level AKA would set for each category. Show it in full.
   - **Surface the downgrades the preview flags — this is not optional.** For the
     recommended posture it is about to write, the preview compares each category
     against its stored setting and flags any that would be **LOWERED** from a
     stronger existing one (e.g. an existing `block`/`redact` dropping to
     `warn`/`monitor`), printing a `WARNING` line summarizing them. Call these out
     prominently: a user who hardened a category must **explicitly approve weakening
     it** before applying.
3. **The false positives to be suppressed (the human gate).** The masked value,
   rule, and masked context for each detection the writeback would suppress —
   the routine noise being dismissed. This is the checkpoint that stops a genuine
   secret being silenced: the user reads the masked evidence and approves it.
4. **Explain what surfaced, in plain language.** When the frame carries
   `maskedFindings`, walk through them — what each one is, where it showed up,
   and why it matters — grounded entirely in that array: every count you speak
   equals the frame's own count for it (`counts.important`/`counts.total`, or
   a specific finding kind's count), and every value you reference appears
   masked, exactly as the frame gives it — never a raw value, never an
   invented one. This is an actual explanation of the known findings, not a
   restatement of the headline's counts. When the frame carries no
   `maskedFindings` (nothing surfaced, or a fallback floor ran), skip this —
   the calibrated-result card already said so; do not invent narration over a
   missing signal.
5. **Offer an exception for a grounded false-positive pattern.** When the
   frame carries `falsePositivePatterns`, name each group's pattern and count
   **strictly from that signal** — never invent a pattern name or fabricate a
   count. For each group, ask — per the execution contract's decision rules —
   whether to set a pre-filled exception, with a duration choice (the exception
   scope axis — `once` / `temporary` / `permanent`):

   **Make an exception for `<pattern>` (×N)?** — "This `<pattern>` looks like a
   test fixture — want me to set an exception so it stops popping up?"

   1. **Once** — just this once — expires in 30 minutes
   2. **Temporary** — for a set window, then I'll check it again
   3. **Permanent** — stays until you revoke it
   4. **Not now** — skip — I won't write anything

   **Temporary needs a concrete window.** `once` and `permanent` fully determine
   the scope on their own, but `temporary` does not — resolving it into the
   stored `{scope, expiresAt, maxUses}` triple requires an actual duration, and
   you must **never** invent or default one. When the user picks **Temporary**,
   follow up with a second question that offers concrete windows only
   — `30m` / `1h` / `24h` (the exception scope resolver accepts `<n>m`/`<n>h`,
   capped at 24h; a longer bypass is a `permanent` grant, not a forgotten timer)
   — and resolve the exact chosen string through that resolver. **Once** and
   **Permanent** take no follow-up.

   Accepting surfaces the exact pre-filled exception — one **per distinct value
   identity** (`ruleId`/`valueFingerprint`/`keyVersion`) at the chosen
   `{scope, expiresAt, maxUses}` — for review, and the marked pattern is
   suppressed as part of the calibration plan confirmed below (the same store
   the aka-exceptions skill reads). A group whose displayed pattern covers more
   than one distinct value surfaces one exception per distinct value — never a
   single grant collapsing them — and a value missing its exact identity is not
   offered for. Declining surfaces nothing; this offer is separate from the
   calibration plan's suppressions confirmed below, so declining here changes
   nothing about that confirmation. When the frame carries no
   `falsePositivePatterns` (nothing was marked a likely false positive, or the
   scan was declined), skip this entirely — no offer, nothing invented
   (fail-open).

Then ask — per the execution contract's decision rules, never answering for the
user — to confirm:

**Want me to apply this?** — "I'll set these levels and suppress the false
positives above."

1. **Yes, apply** _(recommended)_ — write the posture and suppressions exactly as
   previewed.
2. **Adjust a category** — "change one or more first; keep the rest as I
   recommend"

Do **not** proceed until the user picks one. On **Yes, apply**, continue to
step 5 and apply the previewed plan verbatim — that is the confirm spine,
unchanged. On **Adjust a category**, take the **adjust fork** (step 4b), which
applies within the fork and rejoins the spine at the installed summary (step 6).

## 4b. Adjust a category — the override fork

The **adjust base is the calibrated recommended posture the preview just
printed** — the condensed one-row-per-pack view from step 4, not the cold-start
severity floor. The user changes the packs they want and keeps the rest as
recommended.

1. **Collect the changes.** Ask — per the execution contract's decision rules —
   which packs to change and to which level (monitor/warn/redact/block), one
   clear numbered-option question at a time.

2. **Show the adjust-confirm table.** Compose the merged 8-pack map — the
   recommended base with the user's picks overlaid — and render the adjust-confirm
   card by passing the calibrated recommended posture as `--recommended` and that
   merged map as `--posture`. Relay its AKA_SHOW region per the execution
   contract — the fenced `category │ recommended │ yours` table, pasted between
   the markers exactly as printed (it is space-aligned monospace; do **not** add
   another code fence, strip the fence, or reformat it):

   ```bash
   node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/start-light.js" --adjust-confirm --recommended '<recommended-json>' --posture '<merged-json>' --current '<current-json>'
   ```

   `<recommended-json>` is the calibrated recommended posture the preview printed
   (the adjust base) — so the `recommended` column shows each pack's calibrated
   level, and a pack calibration escalated above the floor never renders as a
   spurious change. `<merged-json>` is the full 8-pack map — that same recommended
   base with the user's overrides overlaid — so a changed pack reads as a different
   `yours` value and every untouched pack repeats its recommended level.
   `<current-json>` is the `current` object from the plan file at the path step 3
   printed (`Plan saved to: <path>`) — the store's per-category action at preview
   time, the baseline the downgrade check compares against. Pass it verbatim; do
   not retype or summarize it.

3. **Surface any downgrade — the card computes this, you do not.** With
   `--current` passed, the card itself appends the `WARNING: N categories … would
be LOWERED from a stronger existing setting` footer whenever a pick weakens
   enforcement — the same rule and the same wording as the confirm gate above,
   from the same code. Show the card in full, footer included, and when that
   footer is present get explicit approval before saving. Never let an enforcement
   downgrade through without the user having seen it.

4. **Save or back out.** Ask — per the execution contract's decision rules —
   with **N** the number of packs the user changed and **M** the number kept as
   recommended (`M = 8 − N`), both real — never a placeholder:

   **Save your adjustments?**

   1. **Save adjusted — N changed, M as recommended** — apply with the adjusted
      posture.
   2. **Back to recommended** — discard the changes and apply the recommended
      posture instead.

5. **On "Save adjusted" — produce the applying frame here, carrying the adjusted
   posture, then rejoin the spine at the installed summary (step 6).** This fork
   applies within itself and **stands in for step 5**, so step 5 never runs on
   this path. First apply the previewed plan with the **unchanged confirm spine**,
   so the reviewed false positives are dismissed and the recommended base is
   written (the reviewed evidence packs overwrite; the severity floor fill-gaps the
   rest, so a pack hardened out of band is never downgraded):

   ```bash
   node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/apply-suppressions.js" --confirmed --plan <path>
   ```

   If that `--confirmed` run exits non-zero (or `--plan` is missing/unreadable),
   handle it exactly as step 5 does: tell the user the write did not complete, fall
   back to the floor (`onboard.js --floor`), and continue to step 6. Do **not** run
   the overlay below on a failed spine — nothing was written, so there is no
   recommended base to overlay the changes onto.

   Then overwrite **only the packs the user changed** with their chosen levels:

   ```bash
   node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/onboard.js" --posture '<changed-packs-json>'
   ```

   `<changed-packs-json>` carries **only** the packs the user adjusted (not the
   full 8-pack map), so the packs kept as recommended keep the fill-gaps-safe
   values the spine wrote and only the user's explicit, downgrade-approved changes
   overwrite.

   If that overlay exits non-zero, the spine already wrote the recommended base, so
   the store holds a valid posture — but **not** the user's overrides. Tell the user
   their adjustments did not save and the store holds the recommended posture, then
   continue to step 6. Do **not** report the adjusted posture as saved on a failed
   overlay.

   On success, present the applying-frame confirmation the **spine** printed —
   `✓ Set all 8 detection categories · set aside N routine results · Ready: …` —
   the store now holds the adjusted posture. The overlay's own smaller
   `✓ Set all N detection categories` line (the count of just the changed packs)
   is bookkeeping — **do not show it**; the applying frame reports the full
   8-pack posture. Then continue to step 6.

   **On "Back to recommended"** — take the **Yes, apply** path instead: continue
   to step 5 and apply the previewed plan verbatim with no override.

Do **not** write anything until the user has explicitly confirmed at step 4
(Yes, apply) or saved at step 4b (Save adjusted).

## 5. Write the posture and suppressions

On confirmation, run the adapter again with `--confirmed --plan <path>`, passing
the **plan-file path the preview printed in step 3** (`Plan saved to: <path>`). It
reads that saved plan back and applies it **exactly as previewed** — establishing
the **full 8-pack posture** the recommended view showed (the reviewed
evidence packs overwrite; the conservative severity floor fill-gaps the remaining
packs, so a pack the user had already hardened out of band is never downgraded) and
writing one 30-day suppression per confirmed false positive **without re-running the
backfill or the judge**. There is deliberately **no `backfill.js` pipe here**:
re-scanning and re-judging would produce a fresh, non-deterministic plan and
silently defeat the human gate the user just approved.

The posture overwrite and the suppression writes are applied as a **single
all-or-nothing transaction**: a mid-batch failure rolls back the posture change
too, so the store is never left half-applied. That is why the floor fallback below
is safe — a non-zero exit means **nothing** persisted, so re-applying the
conservative floor cannot collide with a partially-written posture.

```bash
node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/apply-suppressions.js" --confirmed --plan <path>
```

The script prints the applying confirmation — `✓ Set all K detection categories
· set aside N routine results · Ready: …` — with both counts threaded from the
real write. Show that line to the user.

If `--plan` is missing or the file is unreadable/invalid, the adapter **fails loud
(non-zero) and writes nothing** — it never falls back to a re-judge. Treat that
like the `--confirmed` failure below: tell the user the write did not complete,
fall back to the floor, and continue to step 6.

If the `--confirmed` run exits non-zero, tell the user the write did not
complete, fall back to the floor (`onboard.js --floor`), and continue to step 6
so setup still finishes.

Step 6 is in [finish.md](finish.md); read it next.
