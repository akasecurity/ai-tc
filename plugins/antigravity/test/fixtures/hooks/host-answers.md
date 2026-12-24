# What Antigravity CLI does — recorded answers and release notes

Recorded on 2026-12-23 on macOS, each version under an empty home folder. Quotes
marked "release notes" are from the notes of the version named.

## `hooks.json` layout

`PreInvocation` and `Stop` handlers wrapped in a group with a `hooks` array, as in
`@akasecurity/ai-tc-antigravity` 0.9.28. `agy plugin validate` 1.6.3 answers:

```
✗ hooks.json: invalid hook "aka-antigravity": PreInvocation[0]: command hook must specify 'command'. The loader skips this whole file
✗ hooks.json: invalid hook "aka-antigravity": Stop[0]: command hook must specify 'command'. The loader skips this whole file
```

- 1.4.6, 1.4.12 and 1.5.21 give the same reason without naming the event.
- 1.1.28 and 1.2.17 answer `[ok]`, and still run none of the hooks.
- With the handlers listed directly, as in this package, 1.6.3 has no line about
  `hooks.json`.

## `skills` in `plugin.json`

With a plain string, 1.2.17, 1.3.6 and 1.4.0 reject the file, and none of the hooks
run. 1.1.28 and 1.2.4 accept it. Release notes, 1.4.5: "Fixed plugins failing to load
when `plugin.json` gives `skills` as a single path string".

## `PLUGIN_ROOT`

Release notes, 1.5.3: "Added the `PLUGIN_ROOT` and `PLUGIN_DATA` environment variables
to hook commands that come from a plugin".

## A list of edits

Release notes, 1.5.22: "Improved the built-in `edit_file` tool to apply multiple
non-overlapping edits to a file in a single atomic call".

## The path of a file tool

1.6.3 refuses a relative `Path` ("must be an absolute path") and creates the file for
an absolute one and for a `file:` URL.

## A PreToolUse hook that runs past its timeout

A plugin hook with a timeout of 2 seconds that sleeps for 6: 1.6.3 runs the call,
1.5.21 refuses it. Release notes, 1.5.25: "Changed user and workspace `PreToolUse`
hooks in `hooks.json` to fail open on execution errors (missing binaries, timeouts,
invalid JSON, or unrecognized decisions) instead of blocking every matching tool
call".

Only 1.5.21 and 1.6.3 were tried around that change. That it came with 1.5.25 is from
the release notes, which name user and workspace hooks, not hooks of a plugin. Texts
that say "before 1.5.25" or "from 1.5.25 on" rest on them.

## A hook that fails in another way

A plugin with one hook that does nothing but fail, on 1.1.28, 1.2.17, 1.4.12, 1.5.21
and 1.6.3, followed by a `run_command` call:

| Hook                                   | Up to 1.5.21 | 1.6.3 |
| -------------------------------------- | ------------ | ----- |
| `PreToolUse`, exits with 1             | refused      | runs  |
| `PreToolUse`, prints invalid JSON      | refused      | runs  |
| `PreToolUse`, runs past its timeout    | refused      | runs  |
| `PreToolUse`, prints nothing, exits 0  | runs         | runs  |
| `PreInvocation`, runs past its timeout | runs         | runs  |

## How much of a skill is read

- The body of a `SKILL.md` is cut after 24,000 bytes when the user starts the skill
  as a slash command: the text ends with `<truncated N bytes>`, on all of the versions
  above. `agy plugin validate` warns from 1.4.6 on: "the body is 59948 bytes; only the
  first 24000 are loaded". 1.1.28 and 1.2.17 print no warning.
- `read_file` 1.6.3 returns "at most 800 lines or 46080 bytes" of a file, refuses a
  relative path, and reads a file beside a plugin's `SKILL.md` without asking.
- The text of the slash command names the path of the `SKILL.md`. Release notes, 1.5.22:
  "Fixed explicit `/<skill>` slash-command invocations omitting the skill's `SKILL.md`
  path".
- `PLUGIN_ROOT` is empty in the shell of `run_command` (1.6.3).

## The conversation id in a command

A command that `run_command` starts has the environment variable
`ANTIGRAVITY_CONVERSATION_ID`. It equals the `conversationId` that `PreToolUse` gets on
stdin, and `PreToolUse` runs before the command (1.1.28, 1.2.17, 1.3.6, 1.4.12, 1.5.21
and 1.6.3).

## `hooks.json` in the log

For a file it rejects, the CLI writes a line "failed to parse hooks for plugin" with
the reason to `~/.gemini/antigravity-cli/log/` (1.1.28 to 1.6.3), also where
`agy plugin validate` answers `[ok]`.
