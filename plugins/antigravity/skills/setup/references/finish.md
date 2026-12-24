# Steps 6 and 7: the installed summary, the handoffs, the close

## 6. Show the installed summary and hand off to the dashboard

Run the first-run script and relay its **install-complete summary** AKA_SHOW
region per the execution contract (live findings/recommendation counts, the
health score when the hooks run, and the per-category posture just written or floored). The
script wraps that summary in a Markdown code fence; paste it between the
markers exactly as printed and do **not** add another code fence, strip the
fence, or reformat it (it is space-aligned monospace that Markdown would
otherwise collapse).

Pass the **surfaced count** captured from step 3's calibration frame
(`counts.important`) as `--surfaced <count>` — this is the 'N worth a look' figure
the script emits in its own machine-readable handoff payload — but only when step 3
carried a surfaced count forward (it printed a `Plan saved to:` path). If the
calibration fell back to the floor (no plan path in step 3 — a fallback branch, or
the scan-ran-clean empty state whose zero-count frame carries nothing to look at),
**omit `--surfaced` entirely** — the script then withholds that payload rather than
fabricating a count.

Alongside it, pass the **surfaced live-key count** — the number of surfaced
live-key secret findings, which is the length of the calibration frame's
`maskedFindings` array (absent ⇒ 0) — as `--live-keys <count>`. This is the
narrower secret subset of the surfaced count; it gates the remediation
chain-entry the handoff offers, so a calibration that surfaced only non-secret
findings passes `--live-keys 0` and offers no remediation.

When `--surfaced` is passed, the script appends that handoff payload as a single
JSON block delimited by `<<<AKA_FRAME_JSON` … `AKA_FRAME_JSON>>>` after the fenced
card. Like step 3's calibration frame, do **not** show this block to the user — it
is additive and machine-only; only the fenced install summary above is
user-facing.

```bash
node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/firstrun.js" --surfaced <count> --live-keys <count> --session "$ANTIGRAVITY_CONVERSATION_ID"
```

**Then hand off to the dashboard.** When the payload carries a positive
`worthALook` count, ask explicitly — per the execution contract's decision rules
— using that count for `N`:

**N worth a look — want to see them in the browser?**

1. **Review leaked keys** — "let's deal with the exposed keys I found" —
   _(offer this option first only when the payload's `options` include
   `enter-remediation`, i.e. `liveKeys > 0`)_; entering it starts the
   secret-leak remediation chain on the surfaced live keys. This composes with —
   never replaces — the dashboard handoff below, so both stay reachable.
2. **Open dashboard** — "open the local dashboard on what I found"
3. **Not now** — "stay here — you can open it anytime"

Use the payload's `worthALook` value for `N` verbatim — do not invent or round it.
Offer **Review leaked keys** exactly when the payload's `options` carry the
`enter-remediation` entry (never otherwise); the **Open dashboard** / **Not now**
handoff is always present. If the payload was withheld (the floor fallback, or
nothing surfaced), skip this handoff question rather than inventing a count.

**If they choose "Review leaked keys"** — read [leaked-keys.md](leaked-keys.md)
and follow it, then come back here for step 7.

## 7. Offer the AKA CLI + local dashboard (opt-in)

Now that the plugin is set up, offer the optional **AKA CLI + local dashboard** —
a richer, still-fully-local surface over the same `~/.aka` store this plugin
writes. The plugin works completely on its own; this is additive (and the path to
future multi-agent support). Ask — per the execution contract's decision rules:

**Want the AKA CLI + dashboard too?** — "The `aka` CLI adds a local user
interface + terminal dashboard and on-demand scans."

1. **Yes, add it** _(recommended)_ — "adds the `aka` command: stats, a terminal
   dashboard, a local user interface, and on-demand scans"
2. **Not now** — "skip — you can add it anytime with the one-liner below"

**Yes, add it** is the install authorization — run the bootstrap installer
directly, with no second question (it downloads the self-contained `aka` binary for
their platform — no Node.js or npm required — and links it onto PATH). Run the
line for their OS:

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/akasecurity/ai-tc/bin-latest/tools/installer/install.sh | sh

# Windows (PowerShell)
irm https://raw.githubusercontent.com/akasecurity/ai-tc/bin-latest/tools/installer/install.ps1 | iex
```

The one-liner pins to the latest published binary release **tag** (`bin-latest`),
never `main` — each binary release (`bin-v*`) moves that tag to its commit, and
the installer verifies the downloaded binary against the release's `SHA256SUMS`
(fail-closed), so a corrupted or tampered download is refused. To pin an exact
version instead, set `AKA_INSTALL_REF=bin-v<version>` before running the line. If
no `bin-v*` release exists yet the one-liner fails closed rather than guessing.

After it completes, point them at `aka init` then `aka dashboard`. If they chose
**Not now**, show the one-liner once so they can add it later, and move on —
declining keeps the plugin fully functional standalone.

**Fail open.** This install is optional, so it must never derail the session. If
the installer fails for any reason — Node missing, network/registry error, a
non-zero exit, or the checksum check rejecting a bad download — briefly report
what happened, show the one-liner so they can retry later, and continue the
wizard normally. The hooks and this setup work without the CLI; the dashboard
needs it.

**Close the wizard.** When the first-run summary could read the records, it showed
the posture and pointed at the aka-dashboard and aka-scan skills. How to close does
not depend on the CLI offer, whether they installed it, declined, or the install
failed.

Take the first of these that fits. In each, say that the settings are saved
only if a write on this run printed its `✓ Set all` line:
`apply-suppressions.js --confirmed`, `onboard.js --floor` or
`onboard.js --posture`. If none did, say instead that they were not saved.

If the summary said "I couldn't check my records just now", whatever it says
about the PreToolUse hook, close with "I could not read my records just now; run
the aka-health skill later." Begin it with "Your settings are saved." if a write
on this run printed its `✓ Set all` line, and with "Your settings were not
saved." if none did.

If the summary said "You're all set", end with one warm close: "That's it — I'm
watching out for Antigravity going forward."

Otherwise do not say that Antigravity is being watched. Close with "I could not
confirm that Antigravity runs the aka-antigravity hooks — they check nothing while
it does not. The summary above says what to look at." Begin it with "Your
settings are saved." if a write on this run printed its `✓ Set all` line, and
with "Your settings were not saved." if none did.

Before you finish, confirm every AKA_SHOW region on the path you took was
relayed to the user. If you summarized one instead of pasting it, paste it now.
