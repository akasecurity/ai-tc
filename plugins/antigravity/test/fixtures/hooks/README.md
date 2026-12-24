# Antigravity hook payloads and validator answers — recorded

The JSON files are what one PreToolUse hook received on stdin from **Antigravity
CLI 1.6.3** (`agy --version`, 2026-12-23, macOS), run with `agy -p` under an
empty home folder. The only plugin copied the stdin of its PreToolUse and
PostToolUse hooks (matcher `.*`) to a file. A scripted model made the three calls,
and the CLI carried out each of them. A fourth call, to `write_to_file`, was
refused as an unknown tool.

- `write_file.pre-tool-use.json`: the text arrives under `Content`.
- `edit_file.single.pre-tool-use.json`: the text arrives under `Replacement`.
- `edit_file.list.pre-tool-use.json`: `Edits` holds one `Target`/`Replacement`
  pair per edit, and there is no `Replacement` beside it.
- `host-answers.md`: how the CLI versions answer to the plugin's manifests, paths
  and slow hooks, with the release notes that say so.

`test/hooks/recorded-payloads.test.ts` checks the field mapping against the JSON
files. It cannot see a change in a newer CLI: that shows only when the three calls
are recorded again with it, in the way described above. The names of versions up to 1.4.0 (`write_to_file`,
`replace_file_content`) are not recorded here.

## What was rewritten before commit

- **Paths**: the empty home became `/Users/dev` and the working directory
  `/Users/dev/project`.
- **`modelName`**: replaced with `<model>`. The hook does not read it.
- **Nothing else was changed.**
