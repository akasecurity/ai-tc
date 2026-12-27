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

```bash
node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/query.js" health --session "$ANTIGRAVITY_CONVERSATION_ID"
```

PowerShell does not know `${PLUGIN_ROOT:-…}`: write the absolute path of the plugin
folder there, and `$env:ANTIGRAVITY_CONVERSATION_ID` for
`$ANTIGRAVITY_CONVERSATION_ID`.

This reads the local store at `~/.aka/data/aka.db` (detection activity, action
breakdown, category coverage, last 7 days). It is read-only. If the store is
empty, the script says so — relay that as-is.

If the output says "aka-antigravity's PreToolUse hook left no mark for this
command", your one sentence of context must repeat that commands may go unchecked
in this session and that the version of the plugin is the first thing to check. If
it says "Could not check whether Antigravity runs aka-antigravity's PreToolUse hook
in this session", say that instead. Do not call the setup healthy in either case.
