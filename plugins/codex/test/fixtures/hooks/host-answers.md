# What Codex CLI does — recorded answers

Recorded on 2026-12-24 on macOS with **codex-cli 0.177.1**, `codex exec`, an empty
home folder and a scripted model endpoint. No real model took part. `<codex>` stands
for `$CODEX_HOME`.

## The shell in which the model runs a command

`PLUGIN_ROOT` and `CLAUDE_PLUGIN_ROOT` are not set. They are set for hooks. These
names with `CODEX` in them are set: `CODEX_APPLY_PATCH_PRESERVE_LINE_ENDINGS`,
`CODEX_CI`, `CODEX_SESSION_ID`, `CODEX_THREAD_ID`, `CODEX_TOOL_CALL_ID` and
`CODEX_VERSION`. `CODEX_HOME` is there only when it was set for Codex itself.

`node "${PLUGIN_ROOT}/scripts/intro.js"` ends with
`Error: Cannot find module '/scripts/intro.js'`.

## Where the model learns the path of a skill

Every request lists the skills, with a table for the start of each path:

```
### Skill roots
- `r1` = `<codex>/plugins/cache/local/aka-codex/0.9.28/skills`
### Available skills
- aka-codex:aka-audit: (file: r1/audit/SKILL.md)
```

A prompt that names the skill, `$aka-codex:aka-audit`, also adds the whole file, with
its absolute path:

```
<skill>
<name>aka-codex:aka-audit</name>
<path><codex>/plugins/cache/local/aka-codex/0.9.28/skills/audit/SKILL.md</path>
```

## Relative paths in a skill

The rule depends on the model:

- `gpt-5.5`: "When `SKILL.md` references relative paths (e.g., `scripts/foo.py`),
  resolve them relative to the directory containing that expanded `SKILL.md` first, and
  only consider other paths if needed."
- `gpt-6.2-sol`: "Resolve relative paths against the directory containing a
  filesystem-backed `SKILL.md`."
- A model name that Codex does not know gets neither.

The shell itself starts in the folder of the project, so a relative path that is run as
written points into the project.

## The install folder

`<codex>/plugins/cache/<marketplace>/aka-codex/<version>/`. `codex plugin add` of another
version, higher or lower, removes the one before. The same plugin from a second
marketplace is installed beside the first, and both are listed under the same names, each
with its own root.
