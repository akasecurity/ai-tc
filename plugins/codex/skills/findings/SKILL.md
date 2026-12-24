---
name: aka-findings
description: List recent AKA findings (masked) from the local store
---

# AKA findings

Run the read script and show the user its output **exactly as printed**. The
script already prints its content inside a Markdown code fence — reproduce that
verbatim and do **not** add another code fence, strip the fence, or reformat it.
The fence is required: it is a space-aligned monospace table that Markdown would
otherwise collapse. Do not reformat the columns or restate each row.

If the user asked to filter by severity — e.g. `--critical`, `--high`,
`--medium`, `--low`, or `--severity <level>` — pass that flag through to the
script unchanged. Otherwise run it with no flag.

In the commands below, `/<plugin-root>` stands for the absolute path of this plugin's
folder: the absolute path of this `SKILL.md`, as Codex gave it to you, without
`/skills/<name>/SKILL.md` at its end. Write that path in place of `/<plugin-root>`;
this shell has no variable for it. Do not search for the folder: another version of
the plugin may be installed beside it.

```bash
node "/<plugin-root>/scripts/query.js" findings [--severity <critical|high|medium|low>] --session "${CODEX_SESSION_ID}"
```

This lists the most recent findings from `~/.aka/data/aka.db` with their rule,
category, severity, action taken, and the **masked** match (raw secrets are
never stored), narrowed to one severity when a filter is given. It is read-only.
