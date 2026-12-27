---
name: aka-health
description: Show AKA detection activity and local security posture
---

# AKA health

Run the read script and show the user its output **exactly as printed**. The
script already prints its content inside a Markdown code fence — reproduce that
verbatim and do **not** add another code fence, strip the fence, or reformat it.
The fence is required: it is space-aligned monospace (gauges, bars, a 7-day chart)
that Markdown would otherwise collapse. Do not reformat or summarize the table;
you may add at most one short sentence of context after it.

In the commands below, `/<plugin-root>` stands for the absolute path of this plugin's
folder: the absolute path of this `SKILL.md`, as Codex gave it to you, without
`/skills/<name>/SKILL.md` at its end. Write that path in place of `/<plugin-root>`;
this shell has no variable for it. Do not search for the folder: another version of
the plugin may be installed beside it.

```bash
node "/<plugin-root>/scripts/query.js" health --session "${CODEX_SESSION_ID}"
```

This reads the local store at `~/.aka/data/aka.db` (detection activity, action
breakdown, category coverage, last 7 days). It is read-only. If the store is
empty, the script says so — relay that as-is.

If the output says "Codex left no mark of aka-codex's PreToolUse hook for this
command", your one sentence of context must repeat that commands may go unchecked
in this session and that the user has to trust the hooks in `/hooks`. If it says
"Could not check whether Codex runs aka-codex's PreToolUse hook in this session",
say that instead.
Do not call the setup healthy in either case. Only the user can trust hooks; do
not try to do it for them.
