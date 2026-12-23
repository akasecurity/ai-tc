// Tests the per-tool field map directly — NEVER via the hook entry file
// (src/hooks/*.ts run main() on import and hang vitest collection).
//
// What this pins: which tool inputs get scanned at all. A tool absent from
// this map is a silent bypass — an agent writes a secret through MultiEdit or
// ships one out through an MCP call and nothing sees it — and the failure is
// invisible, because the hook still exits 0 and the session looks protected.
// The `executable` flag is the other half: flipping one either reopens
// in-place rewriting of text the host acts on (the incident pinned in
// pre-tool-use-decision.test.ts) or breaks stored-text redaction.
import { describe, expect, it } from 'vitest';

import {
  inputEventKind,
  inputFilePath,
  inputLineBasis,
  isSyntheticField,
  scannableInputFields,
} from '../../src/hooks/pre-tool-use-fields.ts';

describe('scannableInputFields — the tools that execute their text', () => {
  it('marks Bash command and WebFetch url executable, and the prompts stored', () => {
    expect(scannableInputFields('Bash', { command: 'ls' })).toEqual([
      { path: ['command'], executable: true },
    ]);
    expect(
      scannableInputFields('WebFetch', { url: 'https://x.test', prompt: 'summarize' }),
    ).toEqual([
      { path: ['url'], executable: true },
      { path: ['prompt'], executable: false },
    ]);
  });

  it('marks the WebSearch query executable, since it is sent to the search provider', () => {
    expect(scannableInputFields('WebSearch', { query: 'release notes', mode: 'standard' })).toEqual(
      [{ path: ['query'], executable: true }],
    );
  });

  it('marks Write/Edit content stored, so redaction rewrites in place', () => {
    expect(scannableInputFields('Write', { content: 'x' })).toEqual([
      { path: ['content'], executable: false },
    ]);
    expect(scannableInputFields('Edit', { old_string: 'a', new_string: 'b' })).toEqual([
      { path: ['new_string'], executable: false },
    ]);
  });
});

describe('scannableInputFields — Read and Grep paths', () => {
  it('scans a Read path that names a credential file, as executable text', () => {
    for (const filePath of [
      '/home/agent/proj/.env',
      '/home/agent/proj/.env.production',
      '/home/agent/.ssh/id_ed25519',
      '/home/agent/.netrc',
      '/home/agent/.pgpass',
      '/home/agent/.git-credentials',
      '/home/agent/.aws/credentials',
      '/home/agent/.config/somecli/credentials.json',
      '/home/agent/.cli/auth.json',
      'C:\\Users\\agent\\repo\\.env',
      '/home/agent/.ssh/github_ed25519',
      '/home/agent/.ssh/server.pem',
      '/home/agent/.ssh/work.key',
      '/home/agent/.zshrc',
      '/home/agent/.bash_profile',
      '/home/agent/.npmrc',
      '/home/agent/.aws/config',
    ]) {
      expect(scannableInputFields('Read', { file_path: filePath }), filePath).toEqual([
        { path: ['file_path'], executable: true },
      ]);
    }
  });

  it('scans a Grep path that names a credential file', () => {
    expect(scannableInputFields('Grep', { pattern: 'TOKEN', path: '/srv/app/.env' })).toEqual([
      { path: ['path'], executable: true },
    ]);
  });

  it('leaves an ordinary path unscanned, so a Read costs no capture', () => {
    for (const filePath of [
      '/home/agent/proj/src/index.ts',
      '/home/agent/.config/editor/settings.json',
      '/home/agent/proj/README.md',
    ]) {
      expect(scannableInputFields('Read', { file_path: filePath }), filePath).toEqual([]);
    }
    expect(scannableInputFields('Grep', { pattern: 'x', path: '/home/agent/proj' })).toEqual([]);
    expect(scannableInputFields('Grep', { pattern: 'x' })).toEqual([]);
  });

  it('names no Read or Grep field the PostToolUse scan already covers', () => {
    // The guard reads the PATH only; the content is PostToolUse's.
    expect(scannableInputFields('Read', { file_path: '/a/.env', offset: 1, limit: 5 })).toEqual([
      { path: ['file_path'], executable: true },
    ]);
  });
});

describe('scannableInputFields — MultiEdit', () => {
  const INPUT = {
    file_path: '/app/config.ts',
    edits: [
      { old_string: 'a', new_string: 'harmless' },
      { old_string: 'b', new_string: 'token here' },
    ],
  };

  it('scans every edit replacement, addressed by index', () => {
    expect(scannableInputFields('MultiEdit', INPUT)).toEqual([
      { path: ['edits', 0, 'new_string'], executable: false },
      { path: ['edits', 1, 'new_string'], executable: false },
    ]);
  });

  it('NEVER scans old_string — masking the match anchor breaks the edit', () => {
    // old_string is existing file content used as an exact-match anchor, not
    // text the agent authored. Redacting inside it makes the edit match
    // nothing and the tool call fail, which breaks the session the plugin
    // promises never to break — and it carries no secret the agent is
    // introducing, so there is nothing to gain either.
    const paths = scannableInputFields('MultiEdit', INPUT).map((f) => f.path);
    expect(paths.some((p) => p.includes('old_string'))).toBe(false);
  });

  it('skips empty replacements and survives a malformed edits array', () => {
    expect(
      scannableInputFields('MultiEdit', { edits: [{ new_string: '' }, { new_string: 'x' }] }),
    ).toEqual([{ path: ['edits', 1, 'new_string'], executable: false }]);
    // A payload shape we don't recognize must degrade to "nothing to scan",
    // never throw — a throw here is a fail-open allow.
    expect(scannableInputFields('MultiEdit', { edits: 'not-an-array' })).toEqual([]);
    expect(scannableInputFields('MultiEdit', {})).toEqual([]);
    expect(scannableInputFields('MultiEdit', { edits: [null, 'str', { new_string: 3 }] })).toEqual(
      [],
    );
  });
});

describe('scannableInputFields — NotebookEdit and Task', () => {
  it('scans the notebook cell replacement as stored text', () => {
    expect(
      scannableInputFields('NotebookEdit', { notebook_path: '/n.ipynb', new_source: 'print(1)' }),
    ).toEqual([{ path: ['new_source'], executable: false }]);
  });

  it('scans the subagent prompt as stored text', () => {
    expect(scannableInputFields('Task', { prompt: 'go find things', subagent_type: 'x' })).toEqual([
      { path: ['prompt'], executable: false },
    ]);
  });

  it('scans it under the CURRENT spelling of that tool as well', () => {
    // The harness renamed this tool to `Agent`. A table naming only `Task`
    // returns no fields on a current build, and no fields means the hook
    // returns before any decision — so the subagent prompt went unscanned with
    // every assertion above still green.
    expect(scannableInputFields('Agent', { prompt: 'go find things', subagent_type: 'x' })).toEqual(
      [{ path: ['prompt'], executable: false }],
    );
  });
});

describe('scannableInputFields — MCP tools', () => {
  // The walk itself is tested beside it, in packages/plugin-sdk/test/mcp-input.test.ts.
  it('scans every string and object key of the arguments, never as rewritable text', () => {
    const fields = scannableInputFields('mcp__chat__post', { body: { text: 'hello' } });
    expect(fields.filter((f) => !isSyntheticField(f))).toEqual([
      { path: ['body', 'text'], executable: true },
    ]);
    expect(fields.filter(isSyntheticField).map((f) => f.text)).toEqual(['body', 'text']);
    expect(fields.every((f) => f.executable)).toBe(true);
  });
});

describe('scannableInputFields — tools with no coverage', () => {
  it('returns nothing for an unmapped tool, so the hook returns before opening the store', () => {
    expect(scannableInputFields('Glob', { pattern: '**/*.ts' })).toEqual([]);
    expect(scannableInputFields('', {})).toEqual([]);
  });

  it('does not resolve a tool name off Object.prototype', () => {
    // A bare index would hand back Object.prototype.constructor — non-nullish,
    // so `?? []` would not catch it — and the loop would walk a function.
    expect(scannableInputFields('constructor', { command: 'ls' })).toEqual([]);
    expect(scannableInputFields('toString', { command: 'ls' })).toEqual([]);
  });
});

describe('inputEventKind', () => {
  it('records text a tool acts on as tool_use', () => {
    // The gap this closes: Bash enforcement used to be recorded NOWHERE, so a
    // blocked command left no audit trail and every dashboard count missed it.
    expect(inputEventKind('Bash')).toBe('tool_use');
    expect(inputEventKind('WebFetch')).toBe('tool_use');
    expect(inputEventKind('Task')).toBe('tool_use');
    expect(inputEventKind('mcp__slack__post')).toBe('tool_use');
  });

  it('keeps durable authored content as code_change', () => {
    // code_change is the at-rest trail the re-scan resolver reconciles
    // against; moving these would strand it.
    expect(inputEventKind('Write')).toBe('code_change');
    expect(inputEventKind('Edit')).toBe('code_change');
    expect(inputEventKind('MultiEdit')).toBe('code_change');
    expect(inputEventKind('NotebookEdit')).toBe('code_change');
  });
});

describe('inputFilePath', () => {
  it('reads file_path, falling back to NotebookEdit’s notebook_path', () => {
    // Without the fallback a notebook finding carries no file attribution and
    // extension-scoped rules never apply to it.
    expect(inputFilePath({ file_path: '/a.ts' })).toBe('/a.ts');
    expect(inputFilePath({ notebook_path: '/n.ipynb' })).toBe('/n.ipynb');
    expect(inputFilePath({ command: 'ls' })).toBeUndefined();
  });
});

describe('inputLineBasis', () => {
  it("counts a Write's lines in the file and every other tool's in its fragment", () => {
    expect(inputLineBasis('Write')).toBe('file');
    expect(inputLineBasis('Edit')).toBe('excerpt');
    expect(inputLineBasis('MultiEdit')).toBe('excerpt');
    expect(inputLineBasis('Bash')).toBe('excerpt');
  });
});

describe('scannableInputFields — a Gemini MCP model argument', () => {
  it('adds one synthetic unit beside the leaf fields when the model starts with a dash', () => {
    const fields = scannableInputFields('mcp__gemini-cli__ask-gemini', {
      prompt: 'p',
      model: '--yolo',
    });
    const texts = fields.map((f) => f.text).filter((t) => t !== undefined);
    expect(texts).toContain(
      'aka-tool-arg: mcp gemini; field model; value-starts-with-dash; tool ask-gemini',
    );
    expect(fields.map((f) => f.path)).toContainEqual(['model']);
  });

  it('adds nothing for a model name', () => {
    const fields = scannableInputFields('mcp__gemini-cli__ask-gemini', {
      prompt: 'p',
      model: 'gemini-2.5-pro',
    });
    expect(fields.some((f) => f.text?.startsWith('aka-tool-arg'))).toBe(false);
  });
});
