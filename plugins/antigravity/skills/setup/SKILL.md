---
name: aka-setup
description: Set up AKA Security — calibrate notifications and detection posture from Antigravity's real activity.
---

# AKA setup wizard

You are onboarding the AKA Security plugin for this machine. AKA works
fully locally with **zero backend and zero Docker**: detection runs in-process
and findings persist to a local SQLite store at `~/.aka/data/aka.db`.

This wizard tells a **calibration story**: introduce AKA → show what it does →
offer one retroactive scan → report the real numbers it found and the posture it
recommends → apply on confirmation → show the installed summary → hand off to the
dashboard. Everything the user sees is derived from their _actual_ history — never
a fabricated or demo number. When there isn't enough history to judge, the wizard
falls back to a conservative severity-derived floor instead of guessing.

The false-positive/severity judgment needs the raw (unmasked) findings to rate
them accurately, so it **sends them to the model API** through separate `agy`
subprocesses (a large history is judged in several batches). Two things
cross for each finding: its **raw value**, and about **120 characters of the
surrounding transcript text** on either side of it — re-masked first, so any
_other_ detectable secret in that window never leaves raw. The transcript
file's path, the value's fingerprint, and the fingerprint key version are
**dropped before egress**. A copy of the raw value **leaves the machine**, sent
to the model provider like any other Antigravity prompt. You act only on the
raw-free plan the subprocesses print back.

Two limits of this host are worth knowing before you consent, because they are
weaker than the Claude Code and Codex plugins' equivalents:

- **The `agy` CLI documents no ephemeral mode.** Every run is written to your
  conversation store, raw values and all: under `~/.gemini/antigravity-cli/`
  (`brain/` and `conversations/`), with `~/.gemini/antigravity/` read and
  cleaned too. This backfill scans the `brain/` folders of both. AKA therefore
  **deletes the judge's own conversation itself** as soon as the run ends. That
  deletion is best effort: if the process is killed between the write and the
  cleanup, the conversation stays on disk until you remove it.
- **Deleting the conversation is not network isolation.** It is a local-write
  cleanup only; it cannot recall what was already sent.

Reading history is granted in step 1; **sending findings to the model is a
distinct consent, collected in step 3 before the judgment pipe runs** — the
judge refuses to run without it.

Follow the steps below **in order**. Nothing is written to the policy store
until step 5 (or a floor fallback in step 3 if the calibration can't complete).

## The files of this skill (read before step 0)

This file holds the flow, the rules for every step, and steps 0 to 2. The rest
is in files beside it, in the folder `references/`. **When a step below names a
file, read that whole file before you say or run anything for that step.** Never
do such a step from memory or from its short description here: the consent
wording, the fallbacks and the write rules are only in the file. If you no longer
have the text of a file you read earlier, read it again.

The file tool needs an absolute path. Take the folder this `SKILL.md` is in; if
you were not given its path, it is
`~/.gemini/config/plugins/aka-antigravity/skills/setup` in a default install,
with `~` written out. If a file cannot be read, stop and tell the user that the
plugin install is incomplete.

The commands use `PLUGIN_ROOT` when the shell has it, and otherwise the default
install folder, `~/.gemini/config/plugins/aka-antigravity`. If the plugin is
installed somewhere else, write the absolute path of the plugin folder, two levels
above this skill's folder, in place of `${PLUGIN_ROOT:-…}`.

They are written for a POSIX shell (sh, bash, zsh). PowerShell does not know
`${PLUGIN_ROOT:-…}`, so write the absolute path there too, and
`$env:ANTIGRAVITY_CONVERSATION_ID` for `$ANTIGRAVITY_CONVERSATION_ID`. It has no `<<'AKA_FRAME'`
either: the commands in `references/leaked-keys.md` need a POSIX shell. Without
one, tell the user that this step cannot run here, change nothing, and go on with
the dashboard.

## Execution contract (read before step 0)

Every script prints output in three region kinds. Your job for each is fixed:

- **`<<<AKA_SHOW … AKA_SHOW>>>`** — relay every AKA_SHOW region verbatim as your
  next message: paste the content _between_ the markers exactly — a card region
  carries its own code fence, a plain confirmation line does not, but either way
  you paste exactly what's between the markers — never the marker lines, never a
  paraphrase or summary.
- **`<<<AKA_FRAME_JSON … AKA_FRAME_JSON>>>`** — machine-only. Parse it if a step
  tells you to read a value from it; never display it.
- **Anything else on stdout** — status for you (paths like `Plan saved to:`,
  errors, exit signals). Act on it; never relay it.

**Collecting a decision.** Wherever a step asks the user a question, ask it as a
normal conversational turn with numbered options for the user to pick from. This
wizard depends on no specific interactive-picker tool being available — present
each option clearly and wait for the user's reply before moving on. If Antigravity
exposes a native multi-choice picker in your environment, prefer that over plain
text; otherwise the numbered-list form is the fallback. Never answer a question
on the user's behalf.

Invariants:

- **Never write a confirmation or acknowledgement the wizard did not emit** — the
  script's AKA_SHOW line is the confirmation.
- **Each step's AKA_SHOW regions must be relayed before you advance.**
- **One question per decision; never re-ask a decision already collected.**

## 0. Show the intro card

Run the intro script and relay its AKA_SHOW region per the execution contract:
paste the content between the markers verbatim, never the marker lines. It
prints a single space-aligned monospace card — name, repository, version, and
what AKA adds — inside a Markdown code fence that is part of that pasted
content. Keep the fence as printed and do **not** add another code fence, strip
the fence, or reformat it (unfenced, Markdown collapses the indentation and
mangles the `●` lines).

```bash
node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/intro.js" "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/plugin.json" --session "$ANTIGRAVITY_CONVERSATION_ID"
```

If the card ends with "aka-antigravity's PreToolUse hook left no mark for this
command", Antigravity most likely does not run the plugin's hooks. "Could not check
whether Antigravity runs aka-antigravity's PreToolUse hook in this session" means
it is not known. The card already says what to check, so relay it and continue with
the wizard; its settings apply once the hooks run.

## 0b. Repo-aware posture check — tighten-only, working-tree only

Before showing any recommended posture — the start-light default table in
step 2 or the calibrated posture in step 4 — look at the **current project's**
working tree yourself, with your own file-reading tools. There is no script for
this: it is your own reasoning over facts you read directly, not the triage
subprocess's raw-free plan, and it needs no user interaction.

**In scope:** the manifest's declared frameworks/dependencies
(`package.json` or equivalent), payment or other third-party API SDKs among
them, CI config (`.github/workflows/`, etc.), and the **presence and names**
of `.env*`/config files as a signal that secrets live on disk here — never
their contents; a secret-bearing file's contents are exactly the kind of raw
value this wizard never reads. **Out of scope:** Antigravity's own history and the
local AKA store (that is the separate, consent-gated scan in steps 1/3) — no
historical read, and no question or other consent interaction of any kind.

The severity-floor default map (secret/pii/financial/phi/code_flaw/custom at
`warn`, code_context/config at `monitor` — the table step 2's start-light card
prints) is both the **floor** this check is measured against and its
**fallback**. From what you directly observe you may **tighten** individual
categories above that floor — raise the level, never lower one below it —
each tightened category carrying a one-line rationale naming the concrete
evidence you found, e.g.:

> Stripe + a `Customer` model here — financial → redact

Present the tightening on whichever recommended posture is about to render, the
same "recommended base + changed-packs overlay" shape step 4b's adjust fork
uses: the tightened categories raise, every other category keeps its existing
recommended level, each carrying its rationale line. Where you compose the view
yourself (the adjust fork, the calibrated result) this tightened recommendation
IS that view; where the view is a script's AKA_SHOW card (the step-2
start-light card, relayed per the execution contract), show the tightened
recommendation and its rationale lines adjacent to that card rather than
rewriting the card's own printed levels.

This tightening is a **display-time recommendation**: it shapes the recommended
posture the user reads, not a separate write. Persisting a tightened level happens
only where the wizard already writes a per-category override — the adjust fork's
`onboard.js --posture` write (step 4b), where the user picks each category's level
explicitly. The keep-defaults path writes the severity floor (`--floor`, step 2)
and the calibrated accept path applies the triage subprocess's saved plan
verbatim (`--confirmed --plan`, step 5); neither carries the tightening on its
own, so a tightened level the user wants persisted is chosen through the adjust
fork. Do **not** bolt on an extra `onboard.js --posture` overlay to auto-re-persist
the tightening across the other paths: it would overwrite — and so could silently
**downgrade** — a category the user had hardened out of band (a tightening is only
guaranteed to raise above the severity floor, not above the user's stored level),
with no downgrade-approval gate. So the tightening is not auto-persisted across
those paths — a tightened level the user wants kept is set through the adjust fork.

**When nothing in the working tree is inferable, change nothing.** Render the
recommended posture exactly as the static frame already gives it — no rationale
line and no tightened category (fail-open).

## 1. Offer the retroactive scan

Ask this **before** anything about detection posture — the posture
recommendation in step 4 is _derived from_ the answer to this question, so it
has to come first. Ask it per the execution contract's decision rules: a
conversational turn with numbered options, waiting for the user's reply.

**Disclose the model-API egress plainly before you show the options — this is what
the user is consenting to, so it must be visible before they choose.** State it in
your own words, without softening it: if they say yes, AKA scans the last 30 days
of Antigravity history, and to rate what it finds it **sends the raw, unmasked values —
including any secrets — to the model API through the `antigravity` CLI**. Name what
travels with each one: **its raw value, and about 120 characters of the
surrounding transcript text on either side** (any other secrets detected in
that window are masked; the rollout file's path stays local). That is real
network egress to the model provider (the same one your
Antigravity session already uses), not a purely local review. **A copy of each value
leaves the machine.** The rollouts those values came from stay on disk
untouched — nothing here removes them; that is the separate redaction step in
step 6. The judge's own conversation IS written to your local Antigravity
history under `~/.gemini/antigravity-cli/` — this host has no ephemeral
mode — and AKA deletes that conversation itself as soon as the run ends, best
effort; a killed process can leave it behind. That cleanup is a local-write
guard only, not network isolation. The findings are also
recorded, masked, to the local store. The grant is revocable from the
dashboard's **Settings → Historical access**, which stops future scans — it
cannot recall anything already sent. Do not present the options until you have
said this.

**Want me to look over what Antigravity has been up to?** — "I'll scan Antigravity's recent work — session rollouts, temp files, agent memory — and send what I find to the model to rate it, so I can tune what I bring you next."

Offer exactly two options:

1. **Yes, take a look** — "scan my real work here; raw findings go to the model to be rated, then tune what you bring me"
2. **Not now** — "start light and I'll learn as we go"

Choosing **Yes, take a look** records the same historical-review consent the wizard has
always recorded — the identical scope (which includes the model-API judgment disclosed
above), the one-time grant, and the same revocation semantics — so the simpler question
broadens nothing about what AKA may access. Those granular scope and revocation details
stay inspectable on request and in the dashboard, under **Settings → Historical access**,
whose own copy repeats the model-API disclosure.

## 1b. Ask about sharing credential sightings — attached machines only

First check whether to ask at all. This reads the attachment and any managed
settings and writes nothing:

```bash
node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/onboard.js" --sighting-share-ask
```

Read `askSightingShare` from its AKA_FRAME_JSON region. When it is `false` —
the machine is standalone, or its organization's managed settings already
decide the answer — **skip this step entirely**: do not ask, do not mention
it, and record nothing. Only when it is `true` does the user see the question.

When it is `true`, read
[references/sighting-share.md](references/sighting-share.md) and ask the question
the way it says, before step 2.

## 2. Save the answer, then branch

Branch on the answer from step 1. On the **Yes, take a look** path the onboarding
writer runs, and it must run **before** the backfill (step 3), because the
backfill script reads `historicalAccess` from the saved settings to decide
whether it's allowed to run. Omitting `--policy` is deliberate — the old global
redact/warn toggle no longer drives enforcement (posture is per-category now);
its field is kept for backward compatibility but this wizard doesn't ask about
it.

**Branch on the choice:**

- **If the user chose "Yes, take a look"** — record the historical-review consent and
  continue to step 3 (which runs the scan and leads to the calibrated result in
  step 4). "Yes, take a look" maps to the existing full historical-review path — no
  access is granted beyond what that path already granted:

  ```bash
  node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/onboard.js" --historical full
  ```

- **If the user chose "Not now"** — take the **start-light** path: read
  [references/start-light.md](references/start-light.md) and follow it. It takes
  **zero historical access** — no history read, no backfill, no consent recorded —
  writes the posture the user picks, and goes on at step 6. **Skip steps 3, 4,
  and 5 entirely.**

## 3. Run the evidence triage

Read [references/calibrate.md](references/calibrate.md) and follow it. It asks for
the **separate consent** to send findings to the model, runs the scan and the
judgment as a preview that writes no posture, and says what to do when there is no
consent, the scan fails, or nothing is found: the severity floor
(`onboard.js --floor`), then step 6. Never run its pipe before that consent.

## 4 and 5. Show the result, get the confirmation, write

Only when step 3 printed a `Plan saved to:` path. Read
[references/confirm-and-apply.md](references/confirm-and-apply.md) and follow it:
the calibrated result, any level that would be **lowered**, the false positives
to be suppressed and for how long, the question whether to apply, adjusting
categories (4b), and the write (5). Do **not** write anything before the user has
confirmed there.

## 6 and 7. Installed summary, dashboard, AKA CLI

Every path ends here, "Not now" and the fallbacks too. Read
[references/finish.md](references/finish.md) and follow it: the installed summary,
the handoff to the dashboard, the offer of the AKA CLI, and the close of the
wizard. If the user picks **Review leaked keys** there, read
[references/leaked-keys.md](references/leaked-keys.md) and follow it before
step 7.

## Known limitations

Antigravity's hooks can do less than Claude Code's. Never imply coverage this
plugin does not have. The full text, with what to tell the user and what to do,
is in [references/known-limitations.md](references/known-limitations.md): read it
when the user asks what AKA catches, why something was not caught, blocked or
shown, why a tool call was denied, how to recover a redacted value, about token
spend, or whether this machine forwards its activity, and when hooks or a setup
script do not work. In short:

- **The IDE does not run plugin hooks.** Live detection and blocking apply only
  to `agy` CLI sessions.
- **Prompts cannot be blocked or redacted**, only recorded afterwards.
- **A redact policy cannot mask.** By default the call runs with the value
  unmasked; the `redactFallback` setting `block` denies it instead.
- **A warn is recorded but not shown** in the session.
- **Tool results are not scanned live**, nor are the edits of
  `multi_replace_file_content`.
- **The history scan** does not read tool-call arguments, and **token usage** is
  not recorded.
- **A hook that is stuck past the host's 10-second timeout** decides nothing:
  newer Antigravity versions then run the call (1.5.25 by the release notes, seen
  on 1.6.3), and older ones deny it without an AKA reason.
- **No hook fires at all**: check the version of the plugin first, then the CLI
  log. An `[ok]` from `agy plugin validate` is no proof that they run.
- **On an Antigravity older than 1.1.10, the `Stop` hook never runs**, so the end
  of a session can show up late.
- **The secret vault is not wired here**: what AKA redacts is one-way.
- **The session shows no AKA notices**: not where its activity goes, not that the
  plugin is out of date, not that the store is redirected.
- **The model judgment needs an `agy` with `--input-format stream-json`**, and on
  Windows a stalled model call may not be bounded.
