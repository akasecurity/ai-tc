# Step 2, "Not now": the start-light path

This path takes **zero historical access**: do **not** read any history, do
**not** run the backfill, and do **not** record consent — nothing about the
machine's past is touched.
Instead present the start-light posture card, write the posture the user picks
(this write **is** the applying frame — it stands in for step 5, which never
runs here because there is no scan plan to apply), and rejoin the spine at the
installed summary (step 6). **Skip steps 3, 4, and 5 entirely** — there is no
scan to triage, no calibrated result to confirm, and no suppression plan to
write. Do the following in order:

1. **Show the start-light card.** Run the start-light script and relay its
   AKA_SHOW card per the execution contract — the
   `● Starting light — your detection categories` heading, the full 8-pack ×
   4-level default posture table, the per-pack rationale, and the re-tune
   hint, pasted between the markers exactly as printed, fence included. It
   reads no history and writes nothing; it only prints the card
   (the severity-floor default map — secret, pii, financial, phi, code_flaw, custom at
   `warn`; code_context, config at `monitor`).

   ```bash
   node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/start-light.js"
   ```

2. **Confirm or adjust.** Ask — per the execution contract's decision rules —
   whether to keep the recommended defaults or tune individual packs:

   **Set your detection categories** — "Keep the defaults I'd recommend, or adjust any of them?"

   1. **Keep defaults** _(recommended)_ — "the careful defaults shown above"
   2. **Adjust** — "change one or more levels, keep the rest as I recommend"

   If they choose **Adjust**, ask again — same decision rules — to collect the
   new level (monitor/warn/redact/block) for each pack they want to change.

3. **Write the chosen posture.** The default map is the severity floor, so
   write the floor first. It only fills packs that have no level yet: a level
   set in an earlier run stays. When the user adjusted packs, then write **only
   the changed packs**, never the full map, which would lower those earlier
   levels without a word:

   ```bash
   # Kept the recommended defaults
   node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/onboard.js" --floor

   # Adjusted one or more packs — <changed-packs-json> holds only those packs
   node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/onboard.js" --floor
   node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/onboard.js" --posture '<changed-packs-json>'
   ```

   Each write prints `✓ Set all K detection categories` (the `--floor`
   write appends ` — safe defaults`), and under it a line starting with `!` when
   a detection pack stays at a lower level of its own. That is the honest
   confirmation here, because nothing was scanned or suppressed. Show the
   `--floor` line to the user. The `--posture` line counts only the changed packs,
   so do not show it: name those packs and their new levels instead. Show a line
   starting with `!` from either write. If the `--posture` write
   fails, say that the changes were not saved. Do **not** invent a dismissed
   count or any calibration counts.

4. **Rejoin the spine at the installed summary (step 6).** Read
   [finish.md](finish.md) and continue with step 6 to show the installed summary
   and hand off to the dashboard, using honest no-scan copy. No scan ran, so
   there is **no surfaced count** — call
   `firstrun.js` with **no `--surfaced` flag**, but still with `--session` (the same
   floor-fallback rule step 6 already follows when no calibration frame was
   emitted). Step 7 then runs as written.
