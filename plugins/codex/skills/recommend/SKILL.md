---
name: aka-recommend
description: Surface AKA's top recommendations from recent findings
---

# AKA recommend

Run the read script and show the user its output **exactly as printed**. The
script already prints its content inside a Markdown code fence — reproduce that
verbatim and do **not** add another code fence, strip the fence, or reformat it.
The fence is required: the output is space-aligned monospace whose lines start
with characters like `1.` and `●`; shown unfenced, Markdown collapses the
indentation and turns those into auto-numbered lists and bullets. You may expand
on the suggested next steps if the user asks, but lead with the output as-is.

In the commands below, `/<plugin-root>` stands for the absolute path of this plugin's
folder: the absolute path of this `SKILL.md`, as Codex gave it to you, without
`/skills/<name>/SKILL.md` at its end. Write that path in place of `/<plugin-root>`;
this shell has no variable for it. Do not search for the folder: another version of
the plugin may be installed beside it.

```bash
node "/<plugin-root>/scripts/query.js" recommend --session "${CODEX_SESSION_ID}"
```

This groups recent findings by category (ranked by severity, then frequency) and
prints a plain-language next step for each. It is read-only over
`~/.aka/data/aka.db`.
