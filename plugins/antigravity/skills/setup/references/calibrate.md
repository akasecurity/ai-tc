# 3. Run the evidence triage — off-transcript judgment, nothing written yet

**Model-judge consent — a distinct opt-in, asked here before the pipe.** The
false-positive/severity judgment runs by sending each finding to the model API
through `antigravity`. That is a separate egress from the historical-read consent
collected in step 1 (which only let AKA _read_ the local rollouts), so it needs
its own explicit grant. Before running the pipe, restate plainly what leaves the
machine (the step-1 disclosure's payload: each raw value plus its masked context
window; the file path stays local), then ask as a normal conversational turn
with numbered options — and present both options flat: this grant sends the
user's data off the machine, so do **not** mark either one recommended.

**Send findings to the model to sort real leaks from noise?** — "I'll send each
detected value, plus a bit of surrounding context with any secrets in it masked,
to the model to tell real leaks from routine noise. The file path stays local.
This consent is saved machine-wide in AKA's settings, so it also covers the
same triage step in AKA's other harness plugins on this machine — revoke it
anytime from the dashboard."

1. **Yes, send them** — "let the model triage what I found"
2. **No, keep it local** — "skip the model triage and start from the safe defaults"

**Branch on the choice:**

- **If the user chose "Yes, send them"** — record the model-judge consent, then
  run the pipe below:

  ```bash
  node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/onboard.js" --model-judge-consent
  ```

- **If the user chose "No, keep it local"** — do **not** run the pipe. The judge
  refuses to run without consent (it would only print a clean skip line and a
  zero-count frame), so there is no calibrated plan to confirm. Fall back to the
  conservative severity floor exactly as step 2's start-light path does — write
  the floor, tell the user the model triage was skipped, and continue to step 6
  with **no `--surfaced` flag**:

  ```bash
  node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/onboard.js" --floor
  ```

Pipe the backfill's triage stream straight into the `apply-suppressions`
adapter in **PREVIEW** mode (no `--confirmed`):

```bash
node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/backfill.js" --triage | node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/apply-suppressions.js"
```

The backfill sweeps prior Antigravity CLI conversation transcripts (last 30
days, all conversations) and streams one masked-plus-raw triage hit per line;
masked findings are recorded to the local store as a side effect. The adapter
runs the false-positive/severity **judgment in separate `agy` subprocesses
that send each hit's raw value and masked context window — never its source
path — to the model API** (a large history is split into several batches; each
run persists a conversation under `~/.gemini/antigravity-cli/`, in `brain/`
and `conversations/`, which AKA then deletes best effort — this host has no
ephemeral mode), then prints back a
**raw-free plan** you can safely show the user:
the calibrated-result card (the real-count headline and the recommended posture),
the per-category reasoning, the masked false positives it would suppress, any
categories it skipped, and its notes.

The command can also print a line on stderr about the conversation of a judgment
run that AKA could not delete or did not find. Show the user every line, in full,
that starts with
`AKA could not delete the conversation` or `AKA found no saved conversation`.

The preview also **persists that exact raw-free plan to a temp file and prints
its path** — a line beginning `Plan saved to: <path>`. Capture that path: step 5
applies **this saved plan verbatim**, so the confirm step performs no second scan
and no second judgment. (The plan file carries only masked/fingerprint/enum data;
it is deleted after a successful apply.)

Alongside the human copy, the preview also emits a **machine-readable calibration
frame** — a single JSON block delimited by `<<<AKA_FRAME_JSON` … `AKA_FRAME_JSON>>>`
carrying the raw-free calibration counts and categories, plus (when the scan
surfaced any) a `maskedFindings` array of raw-free secret-leak summaries. Do
**not** show this block to the user (it is additive to the human copy above).
Capture its `counts.important` value — the **surfaced count** — and pass it to the
first-run summary in step 6 as `--surfaced <count>` — but **only when the preview
also printed a `Plan saved to:` path** (a real calibrated plan to confirm in step
4). The `Plan saved to:` line is the completion signal: a preview that omits it did
not calibrate a plan you can confirm. The fallback branches below carry no
surfaced count; the scan-ran-clean empty state (a scan that completed but
surfaced nothing) emits a zero-count frame but **no plan path**, so it too routes
to the floor branch below rather than step 4.

Also **retain the block's full text verbatim** (not just the counts you read out
of it) — step 6's "Review leaked keys" branch feeds this same text to the
secret-leak remediation entry, which reads its own `maskedFindings` from it,
and step 4's finding narration and step 6's secret-leak narration read the same `maskedFindings` array off it too. When present, the block's
`falsePositivePatterns` array is what step 4 names each pattern and count from — never invent either off-signal.

Everything you show the user in step 4 comes from **this command's output**. You
never read the raw finding values yourself — do not echo, quote, or reconstruct
them; the judge subprocesses send them to the model API and return only the
raw-free plan, so they never enter this conversation.

**Failed or truncated triage — never proceed silently (fallback).** If this
command exits non-zero, or the adapter reports a truncated / sentinel-less
stream, the calibration could **not** complete. Do not guess a posture and do
not leave setup half-applied. Apply the conservative severity floor, **tell the
user it happened**, and continue to step 6:

```bash
node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/onboard.js" --floor
```

Say plainly: the historical scan couldn't finish, so AKA is starting from the
conservative severity floor (high-impact categories at `warn`, observe-only at
`monitor`) instead of a calibrated posture, and it can be re-run any time with
the aka-setup skill.

**Nothing to calibrate.** A scan that **completes but surfaces nothing** prints
the honest **scan-ran-clean** card — `I looked over Antigravity's recent work —
nothing needs your attention right now. You're starting clean; here's what I'd
recommend:` over the recommended posture — with a zero-count calibration frame
(its `counts.important` is `0`) and **no `Plan saved to:` path**. A machine with
no history to scan instead prints the no-history card (`Nothing to learn from
yet — Antigravity hasn't left any work on this machine.` over the start-light table),
and a scan skipped for lack of consent prints `I didn't review anything —
historical access wasn't granted.`. In every one of these cases there's no
evidence to calibrate from and no plan to confirm: show the card the adapter
printed, take the floor branch (`onboard.js --floor`), tell the user the scan
found nothing to calibrate from, and skip to step 6 (with **no `--surfaced`**,
the floor-fallback rule there — nothing was surfaced to carry over). Do **not**
continue to step 4.

## Where to go on

- The preview printed a `Plan saved to:` path: read
  [confirm-and-apply.md](confirm-and-apply.md) and continue with step 4.
- Every other case, after the severity floor is written: read
  [finish.md](finish.md) and continue with step 6, with no `--surfaced` flag.
