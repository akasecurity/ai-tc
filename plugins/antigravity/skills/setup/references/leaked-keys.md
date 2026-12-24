# Step 6, "Review leaked keys": the secret-leak remediation

**If they choose "Review leaked keys"** — run the secret-leak remediation entry's
**present** mode, feeding it the calibration frame block you captured in step 3
(the same text `maskedFindings` came from) on stdin:

```bash
node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/remediate.js" <<'AKA_FRAME'
<the <<<AKA_FRAME_JSON … AKA_FRAME_JSON>>> block captured in step 3, verbatim>
AKA_FRAME
```

It prints the decision as human-facing text, then a machine-readable block
delimited by `<<<AKA_FRAME_JSON` … `AKA_FRAME_JSON>>>` carrying the same decision
structured (do **not** show that block to the user). The human text has three
parts, all of which you **show to the user verbatim, in order**:

1. the templated count line ("I found N exposed secret keys sitting in old
   transcripts."),
2. the fenced finding table (provider, masked token, where, state), and
3. inside that same fence, a most-exposed-first recommendation line and a
   secret-scan chaining line.

This entire human-text block is the entry's AKA_SHOW region — relay it per the
execution contract, pasting it between the markers exactly as printed — do not
drop the recommendation or chaining lines, and do not paraphrase.

Alongside that fenced block, explain the findings in plain language grounded
in the same `maskedFindings` array the block came from — what each finding is
and why it matters, not a bare recital of the count line above it. The same
grounding discipline as step 4's narration applies here: every count you
speak matches the frame's own count, and every value you reference stays
masked. With no `maskedFindings` present there is nothing to narrate beyond
the count line and table already shown — do not invent an explanation.

Then ask — per the execution contract's decision rules — offering exactly these
four options, in order (each option's label maps to the `--option` id shown in
parentheses):

1. **Redact + rotation checklist** (`redact-rotation-checklist`)
2. **Redact only** (`redact-only`)
3. **Set 'secret' to redact** (`set-secret-redact`)
4. **Leave** (`leave`)

**If they chose "Redact + rotation checklist" or "Redact only"** — before running
the route, ask a second question presenting the standing-posture prompt,
offering exactly these four options, in order (each option's label maps to the
`--posture` level in parentheses):

**Set the 'secret' detection level**

1. **Redact** (`redact`)
2. **Warn** (`warn`)
3. **Block** (`block`)
4. **Monitor** (`monitor`)

Then run the entry's **route** mode ONCE with the chosen redact option's id AND
the chosen posture level, feeding it the SAME calibration frame block again on
stdin:

```bash
node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/remediate.js" --option <id> --posture <level> <<'AKA_FRAME'
<the same block>
AKA_FRAME
```

Redaction rewrites the transcript files only. The CLI keeps other copies that
AKA does not rewrite: a database, `conversations/<id>.db` beside `brain/`, and
other files under `brain/<id>/`, such as saved step output. So after either
redact option, tell the user that a struck key can still be in those: rotate the
key, or delete the conversation.

Never run the route a second time for this choice — a repeat call would strike
the already-redacted keys again and corrupt the reported count. Show its printed
result verbatim, in order. For "Redact only" that is the redaction confirmation
then the standing-posture confirmation. For "Redact + rotation checklist" it is
the standing-posture confirmation then the resolved rotation-checklist summary —
which reports the redaction itself, so the script does not print a separate
redaction confirmation ahead of it.

**If they chose "Set 'secret' to redact" or "Leave"** — run the entry's **route**
mode with the chosen option's id (the id in parentheses above, e.g. **Leave** →
`leave`), feeding it the SAME calibration frame block again on stdin:

```bash
node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/remediate.js" --option <id> <<'AKA_FRAME'
<the same block>
AKA_FRAME
```

Show its printed result verbatim — a standing-posture confirmation, or (choosing
"Leave") a plain note that nothing changed. This entry reads its findings from the
calibration frame alone and holds no wizard state of its own, so it works
identically from any caller.

Then go on with the rest of [finish.md](finish.md): the **Open dashboard** /
**Not now** handoff stays available, and step 7 follows.
