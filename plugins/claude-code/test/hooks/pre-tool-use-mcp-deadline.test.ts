/**
 * An MCP call can carry thousands of strings. The host runs a call whose hook
 * timed out, so the scan stops at the call's deadline and the call is refused.
 */
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { openLocalDatabase } from '@akasecurity/persistence';
import {
  bundledDetections,
  LARGE_INPUT_THRESHOLD_CHARS,
  shippedRegexMatchers,
} from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { runPreToolUse } from '../../src/hooks/pre-tool-use-run.ts';
import type { HookOutput } from '../../src/hooks/shared.ts';

// Composed at runtime so the repo's own secret scanning doesn't flag this file.
const KEY = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');

describe('an MCP call whose arguments outlast the scan deadline', () => {
  let home: string;

  beforeEach(() => {
    home = mkdtempSync(join(tmpdir(), 'aka-mcp-deadline-'));
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
    const db = openLocalDatabase(join(home, '.aka', 'data'), {
      shippedRegexMatchers: shippedRegexMatchers(),
    });
    try {
      db.installedPacks.recordInventory(bundledDetections());
      db.installedPacks.setPolicy('aka', 'secrets', 'block');
    } finally {
      db.close();
    }
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    removeTree(home);
  });

  async function answer(a: string[], spent?: boolean): Promise<string> {
    return answerTo('mcp__chat__post', { a }, spent);
  }

  async function answerTo(
    tool: string,
    input: Record<string, unknown>,
    spent?: boolean,
  ): Promise<string> {
    const outputs: HookOutput[] = [];
    await runPreToolUse(
      {
        tool_name: tool,
        tool_input: input,
        session_id: 'sess-mcp-deadline',
        cwd: home,
        hook_event_name: 'PreToolUse',
      },
      (output) => {
        outputs.push(output);
        return Promise.resolve();
      },
      {
        mode: 'hook',
        ...(spent === undefined
          ? {}
          : { scanDeadline: { at: 1_000, now: () => (spent ? 1_000 : 999) } }),
      },
    );
    return JSON.stringify(outputs);
  }

  it('is refused when part of it was left unscanned', async () => {
    const out = await answer(['one', 'two', 'three'], true);
    expect(out).toContain('"permissionDecision":"deny"');
    expect(out).toContain('AKA did not finish scanning this mcp__chat__post call in time');
  });

  // Edits rather than an MCP call: the keys of an MCP call are scanned as well.
  it.each([
    ['its size at the large-input threshold', 0, 'too large for AKA to scan within the time limit'],
    ['the time one character below it', 1, 'AKA did not finish scanning this MultiEdit call'],
  ])('is refused for %s', async (_name, less, reason) => {
    const half = LARGE_INPUT_THRESHOLD_CHARS / 2;
    const out = await answerTo(
      'MultiEdit',
      {
        file_path: join(home, 'a.txt'),
        edits: [half, half - less].map((length) => ({
          old_string: 'a',
          new_string: 'x'.repeat(length),
        })),
      },
      true,
    );
    expect(out).toContain('"permissionDecision":"deny"');
    expect(out).toContain(reason);
  });

  it('is let through when only an empty text was left at the deadline', async () => {
    const edits = (last: string) => ({
      file_path: join(home, 'a.txt'),
      edits: [
        { old_string: 'a', new_string: 'one' },
        { old_string: 'b', new_string: last },
      ],
    });
    expect(await answerTo('MultiEdit', edits('two'), true)).toContain('did not finish scanning');
    expect(await answerTo('MultiEdit', edits(''), true)).toBe('[]');
  });

  it('names the finding that was made in time', async () => {
    const out = await answer([`token ${KEY}`, 'two'], true);
    expect(out).toContain('"permissionDecision":"deny"');
    expect(out).toContain('secrets/aws-access-key');
  });

  it('names the finding on the real clock, however many others there are', async () => {
    const url = 'https://user:pass@example.com/ ';
    const dense = url.repeat(Math.floor(30_000 / url.length));
    const out = await answer([`token ${KEY}`, ...Array<string>(160).fill(dense)]);
    expect(out).toContain('secrets/aws-access-key');
  });

  it('is let through when everything was scanned in time', async () => {
    expect(await answer(['one', 'two', 'three'], false)).toBe('[]');
  });
});
