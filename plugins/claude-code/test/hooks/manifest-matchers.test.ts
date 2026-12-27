// The manifest decides which tool calls the hook is spawned for at all, and
// nothing else in the suite reads it. That is not a small gap: a matcher naming
// a tool the harness no longer sends produces a hook that never runs, and a
// hook that never runs is indistinguishable from one that ran and allowed —
// same empty stdout, same exit 0, no warning anywhere.
//
// It is how the subagent boundary went unguarded. The harness renamed that tool
// from `Task` to `Agent`; the matcher kept saying `Task`, so PreToolUse stopped
// firing on subagent spawns entirely and both the prompt scan and the model
// guard inside it became dead code, silently, on every current build.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { isParseableBinaryVersion } from '@akasecurity/persistence';
import { BASELINE_HOOK_EVENTS, HOST_FLOORS } from '@akasecurity/plugin-sdk';
import { describe, expect, it } from 'vitest';

import { hookServerHandlers } from '../../src/hooks/hook-server/handlers.ts';
import { scannableInputFields, SCANNED_TOOL_NAMES } from '../../src/hooks/pre-tool-use-fields.ts';
import { PROTECTED_PATH_TOOLS } from '../../src/hooks/protected-path-fields.ts';
import { SUBAGENT_TOOLS } from '../../src/hooks/subagent-tools.ts';
import { SCANNED_RESPONSE_TOOL_NAMES } from '../../src/hooks/tool-response.ts';

interface HooksManifest {
  hooks: Record<string, { matcher?: string; hooks?: { command?: string }[] }[]>;
}

const manifest = JSON.parse(
  readFileSync(
    join(fileURLToPath(new URL('../../', import.meta.url)), 'hooks', 'hooks.json'),
    'utf8',
  ),
) as HooksManifest;

/**
 * One manifest entry's matcher, as the regex the harness applies. Claude
 * Code tests a matcher holding regex syntax UNANCHORED — `Bas|Zzz.*` fires on
 * `Bash` — so it is compiled here exactly as written. Wrapping it in `^(?:…)$`
 * would hide every tool name the harness matches by substring (`Task` selecting
 * `TaskCreate`), which is the case the controls below exist to catch.
 */
function entryMatcher(entry: { matcher?: string } | undefined, event: string): RegExp {
  expect(entry, `${event} is registered`).toBeDefined();
  const matcher = entry?.matcher;
  expect(matcher, `${event} declares a matcher`).toBeTypeOf('string');
  return new RegExp(matcher ?? '');
}

/**
 * What a hook event selects across ALL its entries: a tool is covered when any
 * entry's matcher takes it. PreToolUse has two (the node hook, and the Read/Grep
 * path gate that starts it only when needed); reading only the first entry
 * would call Read and Grep unguarded.
 */
function matcherFor(event: string): { test: (tool: string) => boolean } {
  const entries = manifest.hooks[event] ?? [];
  expect(entries.length, `${event} is registered`).toBeGreaterThan(0);
  const matchers = entries.map((entry) => entryMatcher(entry, event));
  return { test: (tool) => matchers.some((m) => m.test(tool)) };
}

/** The PreToolUse entry whose command names `script`. */
function preToolUseEntryRunning(script: string): { matcher?: string } | undefined {
  return manifest.hooks.PreToolUse?.find((entry) =>
    entry.hooks?.some((hook) => hook.command?.includes(`/scripts/${script}`)),
  );
}

// Tools whose names contain a matched tool's name, and which neither hook reads.
const SUBSTRING_NEIGHBOURS = ['TaskCreate', 'TaskUpdate', 'TaskOutput', 'BashOutput'];

describe('the PreToolUse matcher selects every tool the hook can act on', () => {
  it('matches each tool in the static field table', () => {
    // DERIVED rather than listed here, which is the whole point: a tool added
    // to that table and forgotten in the manifest fails this without anyone
    // remembering to extend a list. It speaks only for the STATIC table —
    // MultiEdit and the mcp__* family are dynamic handlers and are named
    // explicitly below instead.
    const matcher = matcherFor('PreToolUse');
    const missed = SCANNED_TOOL_NAMES.filter((tool) => !matcher.test(tool));
    expect(missed, 'tools the hook is never spawned for').toEqual([]);
  });

  it('matches every tool the model guard treats as a subagent spawn', () => {
    // DERIVED from the shared set, not restated. A rename has to reach that
    // set, the field table and both matchers — and a test cross-checking only
    // some of them leaves the rest for a human to notice, which is exactly how
    // `Task` outlived the rename.
    const matcher = matcherFor('PreToolUse');
    const missed = [...SUBAGENT_TOOLS].filter((tool) => !matcher.test(tool));
    expect(missed, 'spawn tools the guard can never see').toEqual([]);
    expect(SUBAGENT_TOOLS.has('Agent'), 'the current spelling is in the set').toBe(true);
  });

  it('sends Read, Grep and Glob through the path gate, never straight to node', () => {
    // The gate is the cost argument: node takes 70-120 ms to start, and Read
    // is the most frequent tool call there is. A Read matched by the node entry
    // would pay that on every call (or, matched by both, run the check twice).
    const gate = entryMatcher(preToolUseEntryRunning('path-gate.sh'), 'PreToolUse');
    const node = entryMatcher(preToolUseEntryRunning('hook-client.sh'), 'PreToolUse');
    for (const tool of ['Read', 'Grep', 'Glob']) {
      expect(gate.test(tool), `${tool} reaches the gate`).toBe(true);
      expect(node.test(tool), `${tool} skips the hook client`).toBe(false);
    }
    // And the gate takes nothing else: every other tool's check lives in node.
    expect(gate.test('Bash')).toBe(false);
    expect(gate.test('Write')).toBe(false);
  });

  it('starts the path gate for those three tools by exact name only', () => {
    // The harness matches a bare name by substring, so an unanchored
    // `Read|Grep|Glob` also started a shell for `ReadMcpResourceTool` and any
    // other tool with one of those words in its name. None of them has a path
    // field the hook reads: with no scannable field the hook returns before any
    // decision, so leaving them out changes nothing but the process started.
    const gate = entryMatcher(preToolUseEntryRunning('path-gate.sh'), 'PreToolUse');
    for (const tool of ['ReadMcpResourceTool', 'NotebookRead', 'GlobTool', 'GrepSearch']) {
      expect(gate.test(tool), `${tool} skips the gate`).toBe(false);
      expect(
        scannableInputFields(tool, { file_path: '/home/agent/.ssh/id_rsa', path: '/x', uri: 'x' }),
        `${tool} has nothing for the hook to scan`,
      ).toEqual([]);
    }
  });

  it('selects every tool the protected-path list governs', () => {
    // Derived from the set the pipeline checks, so a tool added there and
    // forgotten in the manifest fails here instead of never being spawned for.
    const matcher = matcherFor('PreToolUse');
    const missed = [...PROTECTED_PATH_TOOLS].filter((tool) => !matcher.test(tool));
    expect(missed, 'governed tools the hook is never spawned for').toEqual([]);
    expect([...PROTECTED_PATH_TOOLS]).toEqual(
      expect.arrayContaining(['Read', 'Grep', 'Glob', 'Bash']),
    );
  });

  it('matches the dynamic handlers the static table cannot speak for', () => {
    // MultiEdit and mcp__* reach fields through their own branches, so they are
    // absent from SCANNED_TOOL_NAMES and the derivation above says nothing
    // about them.
    const matcher = matcherFor('PreToolUse');
    expect(matcher.test('MultiEdit')).toBe(true);
    expect(matcher.test('mcp__server__tool')).toBe(true);
  });

  it('does not match an unrelated tool', () => {
    // The control: a matcher rewritten to `.*` would pass every assertion above
    // while removing the bound the hook's own cost argument rests on.
    const matcher = matcherFor('PreToolUse');
    expect(matcher.test('LS')).toBe(false);
    expect(matcher.test('TodoWrite')).toBe(false);
    for (const tool of SUBSTRING_NEIGHBOURS) expect(matcher.test(tool), tool).toBe(false);
  });
});

describe('the PostToolUse matcher selects every tool whose output the hook scans', () => {
  it('matches each tool in the static response table', () => {
    // Derived from the response table, so a tool added there and forgotten in
    // the manifest fails here.
    const matcher = matcherFor('PostToolUse');
    const missed = SCANNED_RESPONSE_TOOL_NAMES.filter((tool) => !matcher.test(tool));
    expect(missed, 'tools whose output is never scanned').toEqual([]);
    expect(SCANNED_RESPONSE_TOOL_NAMES).toEqual(
      expect.arrayContaining(['Bash', 'Read', 'WebFetch', 'Grep', 'WebSearch', 'Agent', 'Task']),
    );
  });

  it('matches every subagent tool, whose report the hook scans', () => {
    const matcher = matcherFor('PostToolUse');
    const missed = [...SUBAGENT_TOOLS].filter((tool) => !matcher.test(tool));
    expect(missed, 'subagent reports that are never scanned').toEqual([]);
    expect(SCANNED_RESPONSE_TOOL_NAMES).toEqual(expect.arrayContaining([...SUBAGENT_TOOLS]));
  });

  it('matches the mcp__* family, which the static table cannot speak for', () => {
    const matcher = matcherFor('PostToolUse');
    expect(matcher.test('mcp__server__tool')).toBe(true);
    expect(matcher.test('mcp__plugin_reader_web__read_url')).toBe(true);
  });

  it('does not match a tool the hook has no response shape for', () => {
    // The control: a matcher widened to `.*` would pass both assertions above
    // while spawning the hook on every tool call.
    const matcher = matcherFor('PostToolUse');
    expect(matcher.test('Glob')).toBe(false);
    expect(matcher.test('Edit')).toBe(false);
    expect(matcher.test('mcp_server_tool')).toBe(false);
    for (const tool of SUBSTRING_NEIGHBOURS) expect(matcher.test(tool), tool).toBe(false);
  });
});

/**
 * The alternatives a matcher spells, split into exact tool names and patterns.
 * Every hook call is a node process, so a name the hook cannot act on is a
 * process started for nothing on each call of that tool. The coverage cases
 * above say what a matcher must reach; these say it reaches nothing else.
 */
function alternatives(event: string): { names: string[]; patterns: string[] } {
  // An event may carry SEVERAL entries, each with its own hook command: on
  // PreToolUse the scanning hook and the credential-path gate each ride an
  // anchored alternation. The tools the event reaches
  // are therefore the union over every entry, and reading only the first one
  // reports the gate's tools as missing.
  const names = new Set<string>();
  const patterns = new Set<string>();
  for (const entry of manifest.hooks[event] ?? []) {
    const source = entry.matcher ?? '';
    expect(source, `${event} has a matcher on every entry`).not.toBe('');
    // Every entry currently spells the anchored alternation; a bare list is
    // tolerated here only so a manifest that adds one is read, not endorsed.
    const body = /^\^\(\?:(.*)\)\$$/.exec(source)?.[1] ?? source;
    for (const part of body.split('|')) {
      if (/^\w+$/.test(part)) names.add(part);
      else patterns.add(part);
    }
  }
  return { names: [...names].sort(), patterns: [...patterns].sort() };
}

describe('each matcher names only tools its hook acts on', () => {
  it('PreToolUse: the field table, the protected-path tools, the spawn tools, MultiEdit and the mcp__ family', () => {
    const { names, patterns } = alternatives('PreToolUse');
    expect(names).toEqual(
      [
        ...new Set([
          ...SCANNED_TOOL_NAMES,
          ...PROTECTED_PATH_TOOLS,
          ...SUBAGENT_TOOLS,
          'MultiEdit',
        ]),
      ].sort(),
    );
    expect(patterns).toEqual(['mcp__.*']);
    // MultiEdit is in no table, so its place in the matcher rests on the
    // dynamic handler actually reading it.
    expect(
      scannableInputFields('MultiEdit', { edits: [{ new_string: 'x' }] }).length,
    ).toBeGreaterThan(0);
  });

  it('PostToolUse: the response table and the mcp__ family', () => {
    const { names, patterns } = alternatives('PostToolUse');
    expect(names).toEqual([...new Set([...SCANNED_RESPONSE_TOOL_NAMES, ...SUBAGENT_TOOLS])].sort());
    expect(patterns).toEqual(['mcp__.*']);
  });
});

describe('the model-switch hooks stay registered', () => {
  it.each(['PreModelSwitch', 'PostModelSwitch', 'UserPromptSubmit'])(
    '%s is present in the manifest',
    (event) => {
      // The prohibited-model feature is three seams and each rides a different
      // event. Losing one from the manifest silently removes a third of the
      // control with every test on its logic still green.
      expect(manifest.hooks[event], `${event} registered`).toBeDefined();
    },
  );
});

describe('every registered hook event has a decided host floor', () => {
  // A host that does not recognise an event DROPS THAT ENTRY and loads the rest
  // ("unknown hook event; entry ignored"), so registering a newly-introduced
  // event silently gives users on older hosts a plugin that looks healthy with
  // that protection missing. That is what happened with the model-switch pair.
  //
  // The floor table is TypeScript and this manifest is JSON, so no compile error
  // can bind them. This partition is the binding: every event is either old
  // enough that no supported host lacks it, or named by a row that knows which
  // version introduced it. Both directions, because a row naming an event the
  // manifest no longer registers is a floor nobody is being warned about.
  const registered = Object.keys(manifest.hooks);
  const gated = Object.values(HOST_FLOORS).flatMap((row) => [...row.hookEvents]);

  it('classifies every manifest event as baseline or floor-gated', () => {
    const unclassified = registered.filter(
      (event) => !BASELINE_HOOK_EVENTS.includes(event) && !gated.includes(event),
    );
    expect(unclassified, 'events with no decided floor').toEqual([]);
  });

  it('names no event the manifest does not register', () => {
    const stranded = [...BASELINE_HOOK_EVENTS, ...gated].filter(
      (event) => !registered.includes(event),
    );
    expect(stranded, 'floors for events that are not registered').toEqual([]);
  });

  it('puts no event in both halves', () => {
    const both = registered.filter(
      (event) => BASELINE_HOOK_EVENTS.includes(event) && gated.includes(event),
    );
    expect(both, 'events counted as both baseline and gated').toEqual([]);
  });

  it('gives every floor a version the comparator can actually read', () => {
    // `compareBinaryVersions` answers 0 for an unparseable input and 0 is not
    // < 0, so a typo here makes the row silently never fire — reintroducing the
    // exact silent absence the table exists to report.
    for (const [feature, row] of Object.entries(HOST_FLOORS)) {
      expect(isParseableBinaryVersion(row.since), `${feature} since=${row.since}`).toBe(true);
    }
  });

  it('actually gates something', () => {
    // The positive control: an empty table satisfies all three partitions above.
    expect(gated.length).toBeGreaterThan(0);
    expect(registered.length).toBeGreaterThan(BASELINE_HOOK_EVENTS.length);
  });
});

describe('hooks the hook server runs', () => {
  // The client sends the name it is given and falls back to scripts/<name>.js, so
  // the name must be both a script and a handler the server registers.
  const served = (): Set<string> => new Set(hookServerHandlers(() => undefined).keys());
  const clientHook = (event: string): string | undefined => {
    const commands = (manifest.hooks[event] ?? []).flatMap((entry) =>
      (entry.hooks ?? []).map((hook) => hook.command ?? ''),
    );
    expect(commands, `${event} has one command`).toHaveLength(1);
    return /; exec sh "\$\{CLAUDE_PLUGIN_ROOT\}\/scripts\/hook-client\.sh" ([\w-]+)$/.exec(
      commands[0] ?? '',
    )?.[1];
  };

  it.each([
    ['UserPromptSubmit', 'user-prompt-submit'],
    ['Stop', 'stop'],
    ['MessageDisplay', 'message-display'],
  ])('runs %s through the hook client as %s, a hook the server serves', (event, name) => {
    expect(clientHook(event)).toBe(name);
    expect(served().has(name)).toBe(true);
  });

  it('serves every hook the manifest sends to the hook client, and the tool hooks among them', () => {
    const named = Object.values(manifest.hooks)
      .flat()
      .flatMap((entry) => entry.hooks ?? [])
      .flatMap(({ command }) => [...(command ?? '').matchAll(/hook-client\.sh" ([\w-]+)/g)])
      .map((m) => m[1]);
    expect(named).toEqual(expect.arrayContaining(['pre-tool-use', 'post-tool-use']));
    const known = served();
    expect(named.filter((name) => name === undefined || !known.has(name))).toEqual([]);
  });
});
