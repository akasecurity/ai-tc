/**
 * An MCP call can carry thousands of strings. The host runs a call whose hook
 * timed out, so the scan stops at the call's deadline and the call is refused.
 */
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { openLocalDatabase } from '@akasecurity/persistence';
import { bundledDetections, shippedRegexMatchers } from '@akasecurity/plugin-sdk';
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
    const outputs: HookOutput[] = [];
    await runPreToolUse(
      {
        tool_name: 'mcp__chat__post',
        tool_input: { a },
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
          : { scanDeadline: { at: 1_000, now: () => (spent ? 1_001 : 0) } }),
      },
    );
    return JSON.stringify(outputs);
  }

  it('is refused when part of it was left unscanned', async () => {
    const out = await answer(['one', 'two', 'three'], true);
    expect(out).toContain('"permissionDecision":"deny"');
    expect(out).toContain('too large for AKA to scan within the time limit');
  });

  it('names the finding that was made in time', async () => {
    const out = await answer([`token ${KEY}`, 'two'], true);
    expect(out).toContain('"permissionDecision":"deny"');
    expect(out).toContain('secrets/aws-access-key');
  });

  // What is done after the scan counts too: the host waits 10 s for the answer.
  it('is answered in time on the real clock, however many findings there are', async () => {
    const url = 'https://user:pass@example.com/ ';
    const dense = url.repeat(Math.floor(30_000 / url.length));
    const start = performance.now();
    const out = await answer([`token ${KEY}`, ...Array<string>(160).fill(dense)]);
    expect(performance.now() - start).toBeLessThan(9_000);
    expect(out).toContain('secrets/aws-access-key');
  });

  it('is let through when everything was scanned in time', async () => {
    expect(await answer(['one', 'two', 'three'], false)).toBe('[]');
  });
});
