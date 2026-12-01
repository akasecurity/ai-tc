/**
 * The tool call id and origin a Cursor tool capture stores, driven in-process
 * against a real temp home. Each call carries a finding so it records a row.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { runPostToolUse } from '../../src/hooks/post-tool-use-run.ts';
import { runPreToolUse } from '../../src/hooks/pre-tool-use-run.ts';
import { captureStderr } from '../helpers/stderr-capture.ts';
import type { TempStore } from '../helpers/store.ts';
import { FIXTURE, payload, tempStore } from '../helpers/store.ts';

let store: TempStore;

beforeEach(() => {
  store = tempStore();
  captureStderr();
  store.seedPolicy('warn');
});

afterEach(() => {
  vi.restoreAllMocks();
  store.cleanup();
});

async function pre(overrides: Record<string, unknown>): Promise<void> {
  await runPreToolUse(
    'preToolUse',
    JSON.stringify(
      payload('preToolUse', {
        tool_input: { command: `curl -u "${FIXTURE.example}" x` },
        cwd: store.cwd,
        workspace_roots: [store.cwd],
        ...overrides,
      }),
    ),
    { akaHome: store.akaHome },
  );
}

async function post(overrides: Record<string, unknown>): Promise<void> {
  await runPostToolUse(
    'postToolUse',
    JSON.stringify(
      payload('postToolUse', {
        tool_output: `TWILIO=${FIXTURE.example}`,
        cwd: store.cwd,
        workspace_roots: [store.cwd],
        ...overrides,
      }),
    ),
    { akaHome: store.akaHome },
  );
}

function attributes(eventType: string): Record<string, unknown> {
  const rows = store.attributesOf(eventType);
  expect(rows).toHaveLength(1);
  return JSON.parse(String(rows[0])) as Record<string, unknown>;
}

describe('the tool call id on a capture', () => {
  it('stamps it on both halves of a call, and the origin on the result', async () => {
    await pre({ tool_use_id: 'toolu_1' });
    await post({ tool_use_id: 'toolu_1' });
    const call = attributes('tool_use');
    const result = attributes('response');
    expect(call.tool_use_id).toBe('toolu_1');
    expect(result.tool_use_id).toBe('toolu_1');
    expect(call).not.toHaveProperty('origin');
    expect(result.origin).toBe('tool_output');
  });

  it('records a call whose payload has no id', async () => {
    await pre({ tool_use_id: undefined });
    await post({ tool_use_id: undefined });
    expect(attributes('tool_use')).not.toHaveProperty('tool_use_id');
    expect(attributes('response')).not.toHaveProperty('tool_use_id');
  });

  it.each([['x'.repeat(201)], ['   '], [42], [null]])(
    'omits an unusable id (%j) and still records the capture',
    async (id) => {
      await pre({ tool_use_id: id });
      await post({ tool_use_id: id });
      expect(attributes('tool_use')).not.toHaveProperty('tool_use_id');
      expect(attributes('response')).not.toHaveProperty('tool_use_id');
    },
  );
});
