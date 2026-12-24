---
name: aka-tokens
description: Show token usage and estimated cost per model from your local AKA store
---

# AKA tokens

Run the read script and show the user its output **exactly as printed**. The
script already prints its content inside a Markdown code fence — reproduce that
verbatim and do **not** add another code fence, strip the fence, or reformat it.
The fence is required: it is space-aligned monospace (a per-model usage table)
that Markdown would otherwise collapse. Do not reformat or summarize the table;
you may add at most one short sentence of context after it.

In the commands below, `/<plugin-root>` stands for the absolute path of this plugin's
folder: the absolute path of this `SKILL.md`, as Codex gave it to you, without
`/skills/<name>/SKILL.md` at its end. Write that path in place of `/<plugin-root>`;
this shell has no variable for it. Do not search for the folder: another version of
the plugin may be installed beside it.

```bash
node "/<plugin-root>/scripts/query.js" tokens
```

This reads the local store at `~/.aka/data/aka.db` (token counts reconciled from
your Codex CLI rollout files, grouped by provider/model, with estimated USD cost).
It is read-only. Token counts are exact; cost is **derived** at read time — a `—`
means unknown pricing (a local or non-OpenAI model/gateway), so a `≥` total is a
lower bound, not an understatement. If the store is empty, the script says so —
relay that as-is; nothing is wrong.
