# Known limitations

Antigravity's hook contract is narrower than Claude Code's in several ways that
change what AKA can actually do. Be honest about every one of these if the user
asks why something wasn't caught — never imply coverage this plugin does not
have.

**The IDE does not run plugin hooks.** Skills and rules from a plugin load in
the Antigravity IDE and show under Customizations, but the `hooks.json` entries
appear never to fire there; hooks execute in the `agy` CLI. Google has not
documented this either way, so treat it as observed behaviour rather than a
guarantee. The practical consequence is the important part: **AKA's live
detection and blocking only apply to CLI sessions.** Work done in the IDE is not
scanned as it happens. The AKA skills still work in the IDE (they read the same
local store), and the worktree scan (`aka scan`) and the dashboard cover IDE
work after the fact.

**Prompts cannot be blocked or redacted.** Antigravity has no `UserPromptSubmit`
equivalent, and its `PreInvocation` event — the one that fires before the model
is called — carries no prompt text. No event on this host hands a hook the
user's message before the model sees it, so a secret pasted into a prompt
reaches the model. AKA records it (so it appears in findings and the dashboard)
but cannot stop it. This is the single biggest difference from the Claude Code
plugin, where a flagged prompt is blocked outright.

**A redact policy cannot mask, and what it does instead is a setting.** Claude
Code's PreToolUse can hand back rewritten tool arguments; Antigravity's cannot —
its output is `{ decision, reason, permissionOverrides }` with no field for
modified args. So a policy that says "redact" cannot be carried out here at all,
on file writes as much as on shell commands.

What happens in its place is the workspace's **redact fallback** (`redactFallback` in
`~/.aka/settings/settings.json`, or pinned for a machine by an administrator). It ships as **warn**, which on this host means the tool call
**runs with the value unmasked** — and since PreToolUse has no message channel
(below), the warning appears only in findings and the dashboard, not in the
session. Set it to **block** to get the older behaviour, where AKA denies the
call and explains what to remove. Either way the finding is recorded with the
action that actually applied, never as a "redact" that did not happen. Say this
plainly if a user asks why a flagged value went through: this host cannot mask,
and their fallback is set to let it run.

**A warn is recorded but not shown inline.** PreToolUse's output has no
message channel (its `reason` accompanies a deny), so a `warn` policy captures
and ledgers the finding without printing anything in the session. Point the user
at the aka-findings skill or the dashboard to see warns.

**Tool results are not scanned live.** Antigravity's PostToolUse payload does
not include the tool's output at all — it carries the tool call again plus a
step index and an optional error. There is no way for a hook to read, rewrite,
or withhold a tool result on this host. Secrets that appear in command output
are therefore caught after the fact, not before the model sees them.

**History is scanned; token usage is not.** Because of the two gaps above, the
only place prompts and tool results exist for AKA to read is the session
transcript — and the historical scan reads Antigravity's real record shape, so
secrets in past prompts and model messages **are** found by this wizard's
calibration and by the backfill. Three things in that same file are still not
read, and each under-reports rather than mis-reports:

- **Token usage and cost produce nothing.** The transcript carries no token,
  model or cost field at any depth, so the reconcile worker recognizes nothing
  and usage reporting stays empty for Antigravity sessions. Do not tell the user
  their token spend is being tracked here.
- **Tool-call arguments are not scan input.** A secret sitting in a
  `run_command` command line or a `write_file` body is not found by the
  _historical_ scan. The live PreToolUse hook does scan those, so this gap is
  about past sessions, not current ones.
- **The truncated transcript copy is skipped.** Each conversation stores a
  complete file and a truncated one; AKA reads the complete file, so nothing is
  double-counted. A conversation that has only the truncated copy is still
  scanned, but its longer records were already capped on disk and whatever was
  cut is not recoverable.

Live prompt capture remains impossible for the reason given above — no event on
this host hands a hook the prompt text — so what the historical scan finds is
what had already been written to disk.

**`multi_replace_file_content` is not scanned.** Its arguments nest the edits in
a container whose shape is not documented, so AKA does not guess at it. File
writes and edits (`write_file`, `edit_file`, and `write_to_file` and
`replace_file_content` on older versions) and shell commands (`run_command`) are
scanned.

**A hook that gets stuck decides nothing, and what happens to the tool call depends
on the version of Antigravity.** AKA's hooks always print an explicit answer: on a
crash, on bad input, and on their own 8-second watchdog. That watchdog is a timer,
so it cannot interrupt work that blocks the thread: if the local store is heavily
contended (several AKA processes writing at once), a hook can run past
Antigravity's own 10-second timeout before it prints anything.

- **Newer versions run the call**, without a decision from AKA, and the session says
  nothing about it. The finding can be missing from the store too. This was seen on
  1.6.3; Antigravity's release notes put the change in 1.5.25.
- **Older versions deny the call** (seen on 1.5.21), and the user sees "Tool call denied by <hook>"
  with no AKA reason attached. If a user on such a version reports a denial like
  that, this is the likely cause: it is not a policy decision and there is nothing
  wrong with their command. Retrying usually succeeds, since the contention that
  caused it is transient.

Do not describe AKA's scan, or its fail-open guarantee, to a user as absolute: both
hold for every hook that gets a turn on the event loop, which is everything except
a thread that is already blocked.

**If the plugin's hooks do not seem to fire at all**, check in this order:

1. **The version of the plugin**: the `version` in `plugin.json` in the plugin
   folder (`~/.gemini/config/plugins/aka-antigravity` by default). Up to 0.9.28 the
   plugin has a `hooks.json` that Antigravity rejects, and then none of the hooks
   run. Install the newest version and start a new session.
2. **The log of the CLI**: the newest file in `~/.gemini/antigravity-cli/log/`. A
   line `failed to parse hooks for plugin` with this plugin's folder or name means
   that Antigravity skipped the whole `hooks.json`; the rest of the line says why.
3. **`${PLUGIN_ROOT}` in `hooks.json`.** Antigravity sets it for hooks from 1.5.3
   on; before that, each command falls back to the default CLI install location
   (`~/.gemini/config/plugins/aka-antigravity`). If the plugin was installed
   somewhere else, edit `hooks.json` and replace `${PLUGIN_ROOT:-…}` with the
   absolute path to the plugin directory.

The aka-health, aka-findings and aka-recommend skills and this wizard say so when
the PreToolUse hook left no mark for their own command, or when they could not
check it, and then give no health score. They do not check the other hooks.

Do not take `agy plugin validate` as proof that the hooks run. From 1.4.6 on it
names a `hooks.json` that is rejected, but 1.1.28 and 1.2.17 answer `[ok]` for the
same file.

**On an Antigravity older than 1.1.10, the `Stop` hook never runs**, and that is
the host's own behaviour rather than a misconfiguration: hooks declared in
`hooks.json` used to be ordered behind the built-in termination checks, so a
`Stop` entry loaded and was never reached. 1.1.10 moved them in front. The
host's own `/hooks` listing did not show it either — that command omitted
plugin-bundled hooks, which AKA's are, until 1.2.3. What it costs is narrower
than losing the event sounds — AKA's `Stop` hook triggers the background pass
that reads the transcript, and `PreInvocation` and `PostToolUse` trigger it too,
so capture still happens and what is missing is the trigger that reconciles the
tail of a turn once nothing further is coming. On an older host that tail waits
for the next turn — and if the user closes the session after that turn there is
no next turn, so it waits until they reopen that conversation or a history sweep
picks it up — `node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/backfill.js"`, the plain
human-output form of the scan this skill runs during calibration. It covers the
last 30 days and needs the historical-read grant, so it is not a fallback for
a user who declined that; do **not** reach for `--triage` here, which is the
machine JSONL channel for the judge pipeline: it carries `rawMatch` and its
surrounding context unmasked, and its own contract requires a consumer to run
the raw-egress guardrails before either reaches a persisted row, a log, or a
rendered surface.
Check there first if a recent session looks like it is missing its last
exchange. **AKA cannot detect this and will not warn about it**: this host tells
a session nothing about its own version — no payload field, no transcript
record, no environment variable carries one — so if a user asks why the last
stretch of a turn showed up late, ask for their `agy` version rather than
expecting AKA to have flagged it.

**The reversible secret vault is not wired for Antigravity sessions**, so this
wizard does not offer the vault-consent step: everything AKA redacts here is
one-way (the safe direction), and nothing this plugin captures is ever vaulted —
even when vault consent was granted through the Claude Code wizard on the same
machine. Vault pointers minted elsewhere render as literal `[[aka:...]]` tokens
in Antigravity output (there is no display-side hook to badge them), and a
pointer inside a shell command is denied rather than executed or substituted.
If the user asks about recovering a redacted value, point them at the vault
surfaces that do exist on this machine (`aka vault show`, the dashboard's
Vault page) rather than implying this plugin can reveal anything.

**Nothing in the session says where its activity goes.** On a machine attached
to the organization's control plane, the Claude Code and Codex plugins print one
line at session start: forwarding everything, forwarding for the enrolled
repository the session is in, or local-only. This host has no SessionStart
event, and `PreInvocation`, which AKA uses in its place, can only add steps for
the model; it has no field for a message to the user, so no such line is
printed here. `aka status` shows whether this machine is attached, whether it
sends everything or only enrolled repositories, and which repositories are
enrolled.

The two other notices a session start can raise are not seen on this host
either. They are written to the hook's stderr, which Antigravity does not show:
that this plugin is older than another AKA binary on the machine (usually an
`aka` CLI updated without the plugin), and that a store left on the retired
"warn only" handling had its block and redact categories kept at warn. No
command reports the first for this plugin, since it is installed from a local
directory rather than a marketplace, so after updating the `aka` CLI, reinstall
this plugin at the same version. For the second, re-running this setup sets the
per-category enforcement.

This plugin's hooks also warn, on the same unseen stderr, when a path in the
AKA store (`~/.aka`) is a symlink that sends what is recorded somewhere else.
That warning is not seen on this host either. `aka init` reports the same
symlinks, so run it if the store may have been redirected.

**The model-judge step needs an `agy` with the streaming stdin interface.** It
runs `agy --input-format stream-json --output-format stream-json` and writes the
prompt to the CLI's standard input, rather than putting it on the command line.
An older `agy` that does not accept those flags exits non-zero and the step
reports `agy judge subprocess failed`, with no detail beyond the exit status —
the subprocess's own output is deliberately discarded, because it can echo the
raw findings. If a user hits that, the first thing to check is the `agy`
version. Everything before the model pass is unaffected: the calibration
questions, the consent-gated historical read and the local ruleset scan all run,
and every finding is still detected and redacted locally.

**On Windows, a stalled model call may not be bounded.** Where `agy` is a batch
shim (`agy.cmd`, what `npm i -g` writes), AKA has to reach it through
`cmd.exe`. The 180-second limit applies to `cmd.exe`, not to the `agy` process
it starts, so a model call that hangs can hold the step open past that limit
instead of failing cleanly. If the step appears stuck with no output, that is
what it looks like; interrupting it is safe, and nothing is written until the
plan is confirmed. This is not specific to this plugin — the Claude Code and
Codex wizards reach their own CLIs the same way — and it does not arise where
`agy` is installed as a real executable, which AKA then runs directly.
