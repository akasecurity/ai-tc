import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { isShellTool, parseTranscriptToolCalls } from '../../src/history/claude-transcript.ts';

const FIXTURE = readFileSync(
  join(import.meta.dirname, '../fixtures/assumed-cowork-tool-calls.jsonl'),
  'utf8',
);

describe('parseTranscriptToolCalls on a Cowork transcript', () => {
  const calls = parseTranscriptToolCalls(FIXTURE, 0, { cowork: true });
  const byName = (name: string) => calls.filter((c) => c.toolName === name);

  it('targets a workspace bash call by its command', () => {
    expect(byName('mcp__workspace__bash').map((c) => c.target)).toEqual([
      'git status --short',
      'ls -la',
    ]);
  });

  it('falls back to `cmd` when a bash call carries no `command`', () => {
    expect(byName('mcp__workspace__bash')[1]?.target).toBe('ls -la');
  });

  it('targets a workspace web fetch by its url', () => {
    expect(byName('mcp__workspace__web_fetch').map((c) => c.target)).toEqual([
      'https://example.com/docs',
    ]);
  });

  it('targets a file write by its path', () => {
    expect(byName('Write').map((c) => c.target)).toEqual(['/sessions/demo/notes.md']);
    expect(byName('Write')[0]?.filePaths).toEqual(['/sessions/demo/notes.md']);
  });

  it('leaves the target undefined when a workspace tool names nothing recognisable', () => {
    const unknown = parseTranscriptToolCalls(
      JSON.stringify({
        type: 'assistant',
        sessionId: 's',
        timestamp: '2026-06-20T10:00:00.000Z',
        message: {
          content: [{ type: 'tool_use', id: 'toolu_x', name: 'mcp__workspace__bash', input: {} }],
        },
      }),
      0,
      { cowork: true },
    );
    expect(unknown).toHaveLength(1);
    expect(unknown[0]?.target).toBeUndefined();
  });

  it('reads no file path off a workspace bash or fetch call', () => {
    expect(byName('mcp__workspace__bash').every((c) => c.filePaths === undefined)).toBe(true);
    expect(byName('mcp__workspace__web_fetch')[0]?.filePaths).toBeUndefined();
  });
});

describe('a Claude Code transcript naming the workspace tools', () => {
  const calls = parseTranscriptToolCalls(FIXTURE);
  const byName = (name: string) => calls.filter((c) => c.toolName === name);

  it('targets a workspace bash or fetch call by its whole input, as any MCP tool', () => {
    expect(byName('mcp__workspace__bash').map((c) => c.target)).toEqual([
      JSON.stringify({ command: 'git status --short' }),
      JSON.stringify({ cmd: 'ls -la' }),
    ]);
    expect(byName('mcp__workspace__web_fetch').map((c) => c.target)).toEqual([
      JSON.stringify({ url: 'https://example.com/docs' }),
    ]);
  });
});

describe('isShellTool', () => {
  it('is true for Bash, and for the workspace bash tool only in a Cowork transcript', () => {
    expect(isShellTool('Bash')).toBe(true);
    expect(isShellTool('mcp__workspace__bash')).toBe(false);
    expect(isShellTool('mcp__workspace__bash', { cowork: true })).toBe(true);
    expect(isShellTool('Bash', { cowork: true })).toBe(true);
    expect(isShellTool('Read', { cowork: true })).toBe(false);
    expect(isShellTool('mcp__workspace__web_fetch', { cowork: true })).toBe(false);
    expect(isShellTool('bash', { cowork: true })).toBe(false);
  });
});
