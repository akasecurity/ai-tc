### 1. Fail-open everywhere in the plugin

The plugin **must never break a user's Claude session**. Every hook entry wraps `main()` in
try/catch and then calls `process.exit(0)`, so a hook that fails writes **nothing to stdout and
exits 0** — which the hook protocol reads as "no opinion", i.e. allow. Failing open is the
_absence_ of output, not a payload.

**No hook emits `{ action: 'allow' }`, and none should start.** `action` is a `CaptureResult`
field that never crosses the wire; the internal fallback `handleCapture` returns when the runtime
throws is `{ action: 'log' }`, and `'allow'` is only ever assigned to an **excepted** finding.
Emitting a real opinion means writing one JSON object to stdout via `emit()`
(`plugins/claude-code/src/hooks/shared.ts`), which takes the `HookOutput` union rather than
`unknown`, so a payload outside that union cannot reach the wire at all. Its eight shapes are
`decision` and `systemMessage` at the top level, plus one `hookSpecificOutput` per hook variant —
`PreToolUse`'s `permissionDecision`, `PreToolUse`'s `updatedInput` (credential handles replaced by
their values, with no permission decision), `PreModelSwitch`'s `permissionDecision`,
`PostToolUse`'s `updatedToolOutput`, `MessageDisplay`'s `displayContent` and `SessionStart`'s
`additionalContext`. The write is awaited, because
`process.exit` does not flush a pending pipe write and a truncated object reads as invalid JSON,
passing the original payload through unscanned.

That enumeration is derived rather than remembered, because this is the sentence that drifted last
time — it claimed four shapes while six were reaching stdout, and the two it omitted belong to the
two hooks nothing else in this file mentions. `plugins/claude-code/test/hook-output-shapes.test.ts`
reads it and drives it against the union: the count word, the two top-level keys, and each
`hookEventName` paired with the field that distinguishes it. A seventh variant added to
`HookOutput` fails to compile until that test's map names it, and fails that test until this
sentence does.

`plugins/claude-code/test/e2e/fail-open.e2e.test.ts` is what holds this rather than review: it
drives the built hooks against malformed, truncated, binary and oversized stdin, asserting exit 0
and empty stdout, and its `expectNoActionKey` fails any emitted payload carrying an `action` key.
That last check is worth **nothing** on the rows above it, which have already asserted the stdout
is empty — `''` matches no pattern. So the file also drives a real finding through each enforcing
hook at block, redact, warn and log, asserts the shape each cell is expected to emit (the positive
control, without which a hook that stopped emitting would turn every absence assertion back into
the vacuous form), and reads `expectNoActionKey` over the payload that produced. Keep both halves:
the fault rows prove silence, and only the enforcement rows can prove what the noise looks like.

Each command in the Claude Code plugin's `hooks/hooks.json` runs a launcher
(`src/hooks/launch.ts`) that enables Node's compile cache and then loads the hook from
`<name>.body.js`. That path sits before every catch the hook has: when the body cannot be
loaded, the launcher writes one fixed line to stderr (`aka: hook body failed to load;
scanning skipped`), nothing to stdout, and exits 0. `plugins/claude-code/test/e2e/hook-launcher.e2e.test.ts`
drives it.

**One path fails CLOSED on purpose: a field too large to scan in time.** Every capture path
that answers to a deadline builds its runtime with `largeInput`, so a field of
`LARGE_INPUT_THRESHOLD_CHARS` (32,768) or more is scanned in a worker under a hard deadline,
and every bounded scan in one hook process — or one native-host request, or one call the
Claude Code hook server answers — draws on one deadline. Each sits inside whatever would otherwise answer for that path first:

- **Claude Code and Codex** (`plugins/{claude-code,codex}/src/hooks/large-input.ts`): 6 s
  from process start for UserPromptSubmit and PreToolUse, PostToolUse's existing 7 s
  field-loop deadline — inside the host's 10 s. The Claude Code hook server outlives one
  call, so there PreToolUse and PostToolUse each count their deadline from the tool call's
  start (`toolCallScanDeadline`, `callScanDeadline`): two calls served by one process never
  share a deadline, and PreToolUse never shares one with PostToolUse. Within one PreToolUse
  call the large-input bound, the Bash payload loop and the loop over the call's fields
  stop on the same deadline. A call with fields left unscanned at that point is refused,
  as a field too large to scan is. The refusal names the size when the call's texts
  together reach the large-input threshold, and otherwise says that the scan did not
  finish in time; Antigravity's loop over a call's texts does the same.
- **Antigravity PreToolUse** (`plugins/antigravity/src/hooks/large-input.ts`): 5.5 s from
  process start, inside `runHookFailOpen`'s 8 s WATCHDOG rather than the host's 10 s,
  because the watchdog resolves an undecided body with `{"decision":"allow"}` — a refusal
  still being decided when it fires is printed as an allow. The 5.5 s bound each
  large-field scan. The loop over a call's texts (`scan-input.ts`) always starts the
  first text; it starts no other after 5.5 s, or after one second of its own when the hook
  loaded late, and none after 7.5 s. At 7.5 s it gives up a text still being scanned,
  refuses the call and leaves the runtime unclosed, so that the abandoned scan writes
  nothing more.
- **Copilot preToolUse** (`plugins/copilot/src/hooks/large-input.ts`): 15 s from process
  start, inside its 24 s watchdog, which resolves with silence — the no-opinion on both
  dialects.
- **Copilot UserPromptSubmit under VS Code** (the same `largeInputBound` and the same 15 s
  deadline, inside the same 24 s watchdog): refused by exit 2, VS Code's documented blocking
  exit — see the exit-2 exception below.
- **Copilot userPromptSubmitted on the CLI, and postToolUse on both dialects** (the same
  bound and deadline): bounded, with **no refusal half**. Neither has a prompt-stop or
  result-withhold channel this package has confirmed, so a field that comes back
  `scanIncomplete` is reported on the notice channel as too large to scan
  (`unscannedTooLargeMessage` in `plugins/copilot/src/exception-guidance.ts`) — never
  refused, never treated as clean, and counted in the hook fail-open tally.
- **Cursor preToolUse and beforeSubmitPrompt** (`plugins/cursor/src/hooks/large-input.ts`):
  15 s from process start, inside its 24 s watchdog, which resolves with silence — Cursor's
  no-opinion — inside the 30 s `timeout` its installer registers. preToolUse refuses with a
  `permission: "deny"`, beforeSubmitPrompt with `continue: false`. preToolUse also counts MCP
  arguments left past the walk bounds in `plugins/cursor/src/hooks/tool-response.ts` in the
  hook fail-open tally, and reports them on stderr; it does not refuse the call for them,
  and counts nothing for a call it refuses on a finding.
- **Cursor postToolUse** (the same bound and deadline): no refusal half, because the tool has
  already run. A field that comes back `scanIncomplete`, or tool output left past the walk
  bounds, is reported on stderr as unscanned and counted in the hook fail-open tally.
- **The browser extension's native host** (`captureLargeInput` in
  `plugins/browser-extension/src/native-host/host.ts`): 2 s from when it receives a prompt
  capture, with a 500 ms worker start budget drawn from it, because `background.ts`
  answers a relay the host has not answered within `RELAY_TIMEOUT_MS` (3 s) with an error,
  and the content script lets the original message through on an error.

A field whose bounded scan times out or finds no worker comes back as a `block` with
`CaptureResult.scanIncomplete` set and empty `findings`, and the caller REFUSES it wherever
its host has a channel to refuse on: UserPromptSubmit blocks the prompt, PreToolUse denies
the call — Antigravity with an explicit `{"decision":"deny"}`, Copilot in each dialect's own
deny shape, Cursor with `permission: "deny"` — PostToolUse withholds the output, and the native host answers `action: 'block'`
with `CaptureResponse.scanIncomplete`, which the interceptor shows as a too-large banner
with no exception route, leaving the message unsent in the composer; Copilot's VS Code
prompt exits 2. Copilot's CLI userPromptSubmitted and its postToolUse, and Cursor's
postToolUse, are the exceptions named above: the host sends the prompt or delivers the
result whatever the hook answers, so they
REPORT the field as unscanned instead. Why: `scan()` cannot be interrupted (§5), so without the bound a large enough field
keeps the hook busy past whatever answers for it — the host's timeout, a watchdog, the relay
— and every one of those passes the call through unscanned, except Antigravity's kill before
1.5.25, which denies it with no reason. Failing open there IS the gap. The refusal is a RETURNED decision,
never a throw, so nothing else in this section changes: a throw, bad stdin, an unopenable
store and a PostToolUse field the loop deadline never reached all still pass (silently, or
with Antigravity's explicit allow), and a native host that does not answer at all still lets
the message through on the relay's timeout. Anything that skips clean fields, or keys a deny
on a flagged rule, must read `scanIncomplete` first, because a refused field and a clean one
both have no findings — Antigravity's and Copilot's decisions keyed their deny on a flagged
rule, and read a refused field as clean until they did. The Claude Code, Codex, Antigravity
and Copilot `fail-open.e2e.test.ts` drive the refusal through the built hooks with the scan
worker removed (Copilot's also drive the VS Code prompt's exit 2 and the unscanned report on
its CLI prompt and its tool result), Cursor's `test/hooks/pre-tool-use-run.test.ts` and
`before-submit-prompt-run.test.ts` drive it through the handlers with the worker pointed at
an empty location, and the
extension's `test/native-host/scan-worker-bundle.e2e.test.ts` drives it through the built
native host — so every bundle that runs this path also has to SHIP the worker, since a
missing one refuses every large field (or, on those Copilot hooks, reports every one as
unscanned).

**One hook exits non-zero on purpose: a VS Code prompt the Copilot plugin stops.** VS Code
agent mode documents exit 2 as a blocking error and has no stdout field that stops a
prompt, so the Copilot plugin's `runHookFailOpen` (`plugins/copilot/src/hooks/shared.ts`)
writes the reason to stderr and exits `PROMPT_BLOCK_EXIT_CODE` (2) when the VS Code-dialect
prompt handler RETURNS a `VsCodePromptBlock`: on a `block` verdict (a `redact` whose
workspace `redactFallback` is `block` included) and on a prompt that could not be scanned.
No vendor page says what exit 2 does to `UserPromptSubmit` in particular, and the prompt
being withheld has not been observed on a live install; row 4 of
`plugins/copilot/test/fixtures/RECORDING.md` is the recording that would settle it. It is a returned decision,
exactly like a deny: `failOpen` takes a `HookOutput`, so a throw, a decline and the watchdog
still write nothing and exit 0, and the CLI dialect never returns one, because a non-zero
exit there is a deny. `plugins/copilot/test/hook-output-shapes.test.ts` holds the source to a
single non-zero exit behind that check, and `test/hooks/fail-open-wrapper.test.ts` drives the
throw and watchdog paths around it.

**What "fall back to allow" means is the HOST's convention, not a fixed payload.** Claude Code
and Codex read "exited 0, said nothing" as "no opinion" — so a silent `catch` is genuinely
fail-open there. **Antigravity before 1.5.25 reads a failing PreToolUse hook as a `deny`**: one
that exits non-zero, is killed on its timeout, or prints invalid JSON blocks the tool call
outright. 1.5.21 refused the call and 1.6.3 ran it; the release notes put the change in 1.5.25
(`plugins/antigravity/test/fixtures/hooks/host-answers.md`). An exit 0 with nothing printed ran
the call on every version tried, which is an observation and not a promise. So on that host, failing open
means _printing an explicit_ `{"decision":"allow"}` on every path, an answer that does not depend
on how a version reads silence — see `runHookFailOpen` in
`plugins/antigravity/src/hooks/shared.ts`. Before writing a fail-open path for a new harness, check which convention it uses; assuming this one is what turns a crashing
hook into a wedged session.

**That guarantee reaches exactly as far as the event loop does, and the gap is not academic.**
`runHookFailOpen` races the body against a `setTimeout`, so it covers a throw, an undecided
body, and a body that outruns the watchdog — everything that _yields_. It cannot preempt a body
that blocks the thread, because nothing on the calling thread can. A block that clears inside
the host's own 10s still emits and exits 0 — the host's answer needs the block to outlast the HOST,
not merely the watchdog. Two blocking stretches sit on the capture path and compose:
`openLocalDatabase` is synchronous `node:sqlite` whose `PRAGMA busy_timeout = 2000` is charged
per contended **statement** rather than once per open (so the reachable total is a multiple of
2s; a hook that decides on a call opens with `readWhileLocked`, and once that open has waited
out another writer, each statement after it on that connection waits at most 10 ms. Such a
connection serves one hook; see below), and §5's fast-path `scan()` is synchronous and in-process whenever the ruleset carries no
pulled or custom regex rule. `emit` sits outside the race as well, so a stalled pipe has no
deadline at all — and on that path the closing `process.exit(0)` is never reached either. This is §5's argument arriving at a second boundary — the fix for an unbounded stretch is
to move it off the thread, never to lengthen the timer — and the consequence before 1.5.25 is
harsher than a missed scan: the condition that blocks (a contended store, a held lock) persists,
so the denial does too. Do not describe the explicit-allow as unconditional; it is unconditional over
what yields.

Both halves are covered, and by different suites because they fail differently.
`plugins/antigravity/test/hooks/fail-open-wrapper.test.ts` drives `runHookFailOpen` itself —
the throw, the undecided body, the watchdog win, a late rejection that must not surface as an
unhandled rejection (which would exit non-zero, i.e. deny, by a route the wrapper never writes
to), and the synchronous-block limit pinned as behaviour rather than prose. It also asserts one
JSON object, not merely a non-empty stdout: two concatenated objects do not parse, and invalid
JSON is a deny on the older versions.
`plugins/antigravity/test/e2e/fail-open.e2e.test.ts` is the Claude Code sibling's mirror image
and drives all four built hooks against empty, malformed, truncated, scalar, binary and
oversized stdin plus an unopenable store. Every assertion there is a **presence** check —
absence checks are the right shape on a host where silence is the answer and the wrong one here,
where the adapter always prints one and `''` means that it did not.

**`readWhileLocked` comes with a duty: a connection that opened past a lock is closed after the
hook that opened it.** It skipped the open's own seeding and upkeep, and until it closes it gives
up on any write that has to wait longer than those 10 ms. A process that runs one hook does its
part by exiting. A process that runs several closes such a connection after each, as the Claude
Code hook server does with `closingGateways`. A caller that keeps its gateway longer leaves the
flag off. The shared `openGateway` in `@akasecurity/plugin-runtime` always sets it,
`resolveDataGateway` sets it only when asked, and Claude Code's own `openGateway` makes every
caller say which.
