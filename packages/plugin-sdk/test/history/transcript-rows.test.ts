import { describe, expect, it } from 'vitest';

import type { AssistantUsageRecord, ToolCallRecord } from '../../src/history/claude-transcript.ts';
import { llmCallAttributes, toolCallInput } from '../../src/history/claude-transcript.ts';
import { scanText } from '../../src/mask.ts';
import { TARGET_SCAN_MAX_CHARS } from '../../src/truncate-target.ts';

// A value the shipped AWS access-key rule flags, assembled from harmless parts.
const AWS_KEY = ['AK', 'IA'].join('') + 'Q7W3ZP9X' + 'K2LMR8TV';

function reply(usage: AssistantUsageRecord['usage']): AssistantUsageRecord {
  return {
    kind: 'assistant',
    sessionId: 's',
    messageId: 'msg_1',
    uuid: 'a1',
    parentUuid: 'u1',
    model: 'claude-sonnet-4-5',
    usage,
    occurredAt: '2026-12-01T10:00:00.000Z',
    cwd: undefined,
    version: undefined,
    gitBranch: undefined,
    entrypoint: undefined,
  };
}

function call(target: string | undefined, over: Partial<ToolCallRecord> = {}): ToolCallRecord {
  return {
    sessionId: 'inner',
    toolUseId: 'toolu_1',
    toolName: 'Bash',
    uuid: 'a1',
    parentUuid: 'u1',
    occurredAt: '2026-12-01T10:00:00.000Z',
    cwd: undefined,
    inputSize: 12,
    isError: false,
    outputSize: 3,
    target,
    filePaths: undefined,
    searchRoot: undefined,
    keyless: false,
    ...over,
  };
}

describe('llmCallAttributes', () => {
  it('keeps only finite usage fields, in a fixed order', () => {
    const attrs = llmCallAttributes(
      reply({
        input_tokens: 10,
        output_tokens: 5,
        cache_read_input_tokens: Number.NaN,
        cache_creation: { ephemeral_1h_input_tokens: 2 },
        server_tool_use: { web_fetch_requests: 1 },
        service_tier: 'standard',
      }),
      'anthropic',
      'p1',
      'github.com/acme/app',
    );
    expect(Object.keys(attrs)).toEqual([
      'model',
      'provider',
      'message_id',
      'uuid',
      'parent_uuid',
      'run_key',
      'input_tokens',
      'output_tokens',
      'ephemeral_1h_input_tokens',
      'web_fetch_requests',
      'service_tier',
      'scope_key',
    ]);
    expect(attrs.cache_read_input_tokens).toBeUndefined();
  });

  it('omits the run and scope keys when absent', () => {
    const attrs = llmCallAttributes(reply({ output_tokens: 1 }), 'unknown', undefined, undefined);
    expect(attrs.run_key).toBeUndefined();
    expect(attrs.scope_key).toBeUndefined();
  });
});

describe('toolCallInput', () => {
  it('masks the whole target before capping it, and records log-only inspections', () => {
    // The key straddles the 500-character cap: capping first would keep its prefix.
    const target = `${'x'.repeat(490)} ${AWS_KEY} tail`;
    const input = toolCallInput('local_1', call(target), {
      runKey: 'p1',
      scopeKey: 'github.com/acme/app',
      ruleVersions: undefined,
    });
    expect(input).toMatchObject({
      sessionId: 'local_1',
      toolUseId: 'toolu_1',
      parentId: 'local_1',
      rootSessionId: 'local_1',
      startedAt: '2026-12-01T10:00:00.000Z',
    });
    expect(String(input.attributes.target)).toHaveLength(501);
    expect(String(input.attributes.target)).not.toContain(AWS_KEY.slice(0, 8));
    expect(input.inspections.length).toBeGreaterThan(0);
    for (const i of input.inspections) expect(i.actionTaken).toBe('log');
    expect(Object.keys(input.attributes)).toEqual([
      'tool_name',
      'tool_use_id',
      'target',
      'is_error',
      'input_size',
      'output_size',
      'uuid',
      'parent_uuid',
      'run_key',
      'scope_key',
    ]);
  });

  it('scans only the first TARGET_SCAN_MAX_CHARS of the target', () => {
    const opts = { runKey: undefined, scopeKey: undefined, ruleVersions: undefined };
    // A key wholly inside the limit is reported; one wholly past it is not.
    const inside = toolCallInput(
      'local_1',
      call(`${AWS_KEY} ${'x'.repeat(TARGET_SCAN_MAX_CHARS)}`),
      opts,
    );
    expect(inside.inspections.length).toBeGreaterThan(0);
    expect(String(inside.attributes.target)).not.toContain(AWS_KEY.slice(0, 8));
    const past = toolCallInput(
      'local_1',
      call(`${'x'.repeat(TARGET_SCAN_MAX_CHARS)} ${AWS_KEY}`),
      opts,
    );
    expect(past.inspections).toEqual([]);
    // The stored target is still the capped masked prefix.
    expect(String(past.attributes.target)).toHaveLength(501);
  });

  // A match ending exactly on the cut cannot be told apart from one the cut
  // truncated, so it is masked in the scanned prefix but not reported.
  it('masks a key whose last character is the TARGET_SCAN_MAX_CHARS-th, and does not report it', () => {
    const opts = { runKey: undefined, scopeKey: undefined, ruleVersions: undefined };
    const head = `${'x'.repeat(TARGET_SCAN_MAX_CHARS - AWS_KEY.length - 1)} ${AWS_KEY}`;
    expect(head).toHaveLength(TARGET_SCAN_MAX_CHARS);
    const target = `${head} ${'y'.repeat(10)}`;

    expect(toolCallInput('local_1', call(target), opts).inspections).toEqual([]);

    const scanned = scanText(target, undefined, { scanLimit: TARGET_SCAN_MAX_CHARS });
    expect(scanned.findings).toEqual([]);
    expect(scanned.masked).not.toContain(AWS_KEY.slice(0, 8));
    // One character earlier, the same key is reported.
    const earlier = scanText(`${head.slice(1)} ${'y'.repeat(11)}`, undefined, {
      scanLimit: TARGET_SCAN_MAX_CHARS,
    });
    expect(earlier.findings.length).toBeGreaterThan(0);
  });

  it('writes no target and no inspections for a call without one', () => {
    const input = toolCallInput('local_1', call(undefined), {
      runKey: undefined,
      scopeKey: undefined,
      ruleVersions: undefined,
    });
    expect(input.attributes.target).toBeUndefined();
    expect(input.inspections).toEqual([]);
    expect(input.attributes.run_key).toBeUndefined();
    expect(input.attributes.scope_key).toBeUndefined();
  });
});
