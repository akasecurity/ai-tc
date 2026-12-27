// Which tool_input fields carry text worth scanning before a tool runs, and
// how to address them for write-back. The PostToolUse mirror is
// tool-response.ts; the two share the path primitives in paths.ts.
//
// `executable` marks text the host acts on directly (a shell command, a URL to
// fetch): masking inside it doesn't remove the sensitive value from what
// happens — it CHANGES what happens, because the spliced-in `[REDACTED:…]`
// placeholder runs as a different command (a masked SQL predicate matches
// different rows, a masked URL requests a different resource; see the incident
// pinned in pre-tool-use-decision.test.ts). A redact decision on such a field
// escalates to deny rather than rewriting. Write/Edit content and the analysis
// prompts are data handed onward — the masked form IS the intended end state —
// so in-place redaction is correct there and only there.
//
// Kept free of I/O and hook wiring so it unit-tests without a hook process.
import { mcpInputFields } from '@akasecurity/plugin-sdk/mcp-input';
import type { EventKind, FindingContextBasis } from '@akasecurity/schema';

import { mayNameCredentialFile } from './credential-name-hints.ts';
import { mcpToolArgField } from './decoded-content.ts';
import type { PathSegment } from './paths.ts';
import { stringAtPath } from './paths.ts';

export interface ScannableField {
  path: PathSegment[];
  executable: boolean;
  /**
   * Present only for a synthetic scan unit whose text was computed during
   * the MCP walk rather than addressable at `path` in the tool input — the
   * joined-keys chunks `mcpInputFields` appends (see @akasecurity/plugin-sdk/mcp-input). Never resolve or
   * write one of these back through `path`: there is no such position in the
   * real payload. Use `fieldText`/`isSyntheticField` below rather than
   * checking `.text` directly, so every call site agrees on what "synthetic"
   * means. `decidePreToolUse` also refuses to rewrite one of these itself
   * (belt-and-braces beside `executable: true` below — see its own comment).
   */
  text?: string;
}

/** Whether `field` is a synthetic scan unit — see ScannableField.text. */
export function isSyntheticField(field: ScannableField): boolean {
  return field.text !== undefined;
}

/**
 * The text `field` addresses: its precomputed text for a synthetic unit, or
 * whatever string sits at `field.path` in `toolInput`. The one place this
 * resolution happens, so a future synthetic unit can't be handled at one
 * call site and missed at another.
 */
export function fieldText(field: ScannableField, toolInput: unknown): string | undefined {
  return field.text ?? stringAtPath(toolInput, field.path);
}

// Tools whose scannable text is durable content they author, recorded as
// 'code_change'. Everything else this hook scans is text a tool acts on and is
// recorded as 'tool_use'.
const CODE_CHANGE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);

const STATIC_FIELDS: Record<string, readonly ScannableField[]> = {
  Bash: [{ path: ['command'], executable: true }],
  Write: [{ path: ['content'], executable: false }],
  Edit: [{ path: ['new_string'], executable: false }],
  // WebFetch is the classic exfil channel: a secret spliced into the fetched
  // URL leaves the machine before any post-hook can see it. The URL executes
  // (it IS the request), so redact escalates to deny; the prompt is text
  // handed to the fetch-analysis model and redacts in place like Write/Edit.
  WebFetch: [
    { path: ['url'], executable: true },
    { path: ['prompt'], executable: false },
  ],
  // A search query is sent to the search provider, so like a fetched URL it
  // leaves the machine before any post-hook runs; redact escalates to deny.
  WebSearch: [{ path: ['query'], executable: true }],
  // The replacement cell body. `old_string`'s NotebookEdit counterpart does not
  // exist — the cell is addressed by id — so there is no match text to protect
  // here the way MultiEdit needs.
  NotebookEdit: [{ path: ['new_source'], executable: false }],
  // A subagent prompt stays inside the model boundary rather than leaving the
  // machine, but it is still a channel a secret can ride into a context the
  // user never sees. Scanned as data: the masked prompt is a coherent
  // instruction, so redaction is the intended end state and block still blocks.
  //
  // BOTH spellings. The harness renamed this tool — older builds send `Task`,
  // current ones send `Agent` — and a table naming only the old one scans
  // nothing at all on a current build, silently, because an unknown tool yields
  // no fields and the hook returns before any decision.
  Task: [{ path: ['prompt'], executable: false }],
  Agent: [{ path: ['prompt'], executable: false }],
};

// Tools whose input names a file the tool will read, addressed by the field
// holding the path. The path is checked against the credential-file rules
// before the read happens; the content is PostToolUse's to scan. Executable:
// a masked path reads a different file, so a redact on it degrades to the
// workspace's redactFallback like any other executable field.
const PATH_FIELDS: Record<string, readonly ScannableField[]> = {
  Read: [{ path: ['file_path'], executable: true }],
  Grep: [{ path: ['path'], executable: true }],
};

// A Read or Grep path is captured only when it may name a credential file
// (credential-name-hints.ts), which keeps the common Read (source files, docs,
// logs) from paying a capture, and from recording a path finding, for a path no
// credential rule is about. The manifest's path gate filters on the same hints
// before node starts.

/** One field per edit's replacement text. `old_string` is deliberately absent:
 * it is existing file content used as an exact-match anchor, so masking inside
 * it makes the edit match nothing and the tool call fail — breaking the session
 * the plugin promises never to break. It is not text the agent authored, so it
 * carries no secret the agent is introducing. */
function multiEditFields(toolInput: Record<string, unknown>): ScannableField[] {
  const edits = toolInput.edits;
  if (!Array.isArray(edits)) return [];
  return edits.map((_, index) => ({
    path: ['edits', index, 'new_string'],
    executable: false,
  }));
}

/**
 * The tools whose scannable fields come from the STATIC and PATH tables above.
 *
 * Not every tool this hook covers: `MultiEdit` and the `mcp__*` family are
 * handled by the dynamic branches below and appear here in neither case. So a
 * manifest check derived from this catches a tool added to the table and
 * forgotten in the matcher, and nothing about a dynamic handler — which is why
 * the tools reached that way are named in the manifest test directly.
 *
 * Exported for that check: a tool named here that the matcher does not select
 * is a tool the hook is never spawned for, which looks exactly like a tool with
 * nothing to scan.
 */
export const SCANNED_TOOL_NAMES: readonly string[] = [
  ...Object.keys(STATIC_FIELDS),
  ...Object.keys(PATH_FIELDS),
];

/**
 * The scannable fields of a tool's input, each addressing a non-empty string.
 * Empty for a tool this hook has no coverage for, which the caller treats as
 * "no opinion" before opening the store — a cost pre-tool-use.ts's own
 * comment used to describe as free for every MCP call whose values were all
 * non-string. That is no longer most MCP calls: an object key is scannable
 * content too now, so `{ limit: 10 }` or `{ page: 2, archived: false }` — no
 * scannable VALUE, but real keys — yields a joined-keys chunk and pays the
 * full store-open cost the empty-fields path used to skip. The alternative
 * (only emit a key chunk when the payload also has a scannable value) would
 * silently reopen the exact gap this hook exists to close for a payload
 * shaped `{ "<secret>": 123 }` or `{ "<secret>": true }` — a non-string
 * value beside the secret key, with nothing else in the call to save it —
 * so full coverage was kept and the free path narrows to a tool_input with
 * no string keys at all (`{}`, or every key empty).
 */
export function scannableInputFields(
  toolName: string,
  toolInput: Record<string, unknown>,
): ScannableField[] {
  if (Object.hasOwn(PATH_FIELDS, toolName)) {
    return (PATH_FIELDS[toolName] ?? []).filter((field) => {
      const text = fieldText(field, toolInput);
      return text !== undefined && mayNameCredentialFile(text);
    });
  }
  const toolArg = mcpToolArgField(toolName, toolInput);
  const candidates: readonly ScannableField[] = toolName.startsWith('mcp__')
    ? [...mcpInputFields(toolInput), ...(toolArg ? [toolArg] : [])]
    : toolName === 'MultiEdit'
      ? multiEditFields(toolInput)
      : // hasOwn guard: a bare index would resolve Object.prototype members for
        // tool names like 'constructor' (non-nullish, so ?? does not catch them).
        ((Object.hasOwn(STATIC_FIELDS, toolName) ? STATIC_FIELDS[toolName] : undefined) ?? []);

  // Empty and absent leaves are dropped here rather than at each call site, so
  // every returned field is known to resolve to text worth scanning.
  return candidates.filter((field) => {
    const text = fieldText(field, toolInput);
    return text !== undefined && text !== '';
  });
}

/** The event kind a tool's scanned text is recorded under. */
export function inputEventKind(toolName: string): EventKind {
  return CODE_CHANGE_TOOLS.has(toolName) ? 'code_change' : 'tool_use';
}

/** What a finding's line counts in for this tool's scanned field: a Write's
 * `content` is the whole file, so its lines are the file's own; every other
 * field (an edit's replacement text, a command) is a fragment. */
export function inputLineBasis(toolName: string): FindingContextBasis {
  return toolName === 'Write' ? 'file' : 'excerpt';
}

/** The file a tool's input targets, for metadata attribution. NotebookEdit
 * names it notebook_path; without this its findings would carry no file and
 * extension-scoped rules would never apply to them. */
export function inputFilePath(toolInput: Record<string, unknown>): string | undefined {
  return stringAtPath(toolInput, ['file_path']) ?? stringAtPath(toolInput, ['notebook_path']);
}
