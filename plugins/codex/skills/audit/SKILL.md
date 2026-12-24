---
name: aka-audit
description: Show AKA's recent enforcement decisions
---

# AKA audit

Run the read script and show the user its output **exactly as printed**. The
script already prints its content inside a Markdown code fence — reproduce that
verbatim and do **not** add another code fence, strip the fence, or reformat it.
The fence is required: it is a space-aligned monospace table that Markdown would
otherwise collapse. Do not reformat or re-narrate the rows.

In the commands below, `/<plugin-root>` stands for the absolute path of this plugin's
folder: the absolute path of this `SKILL.md`, as Codex gave it to you, without
`/skills/<name>/SKILL.md` at its end. Write that path in place of `/<plugin-root>`;
this shell has no variable for it. Do not search for the folder: another version of
the plugin may be installed beside it.

```bash
node "/<plugin-root>/scripts/query.js" audit
```

This is the decision log: the most recent detections from `~/.aka/data/aka.db`
with the action AKA took (block / redact / warn / allow), the rule, and where it
fired (source tool + event kind). It is read-only.
