import { SOURCE_TOOL } from '@akasecurity/schema';
import { describe, expect, it } from 'vitest';

import { claudeHandoffSession } from '../../src/handoff/claude.ts';
import { codexHandoffSession } from '../../src/handoff/codex.ts';

const jsonl = (records: readonly unknown[]): string =>
  records.map((r) => JSON.stringify(r)).join('\n');

// Records in the shape Claude Code writes: a user or assistant record carries
// `sessionId`, `cwd`, `isSidechain` and a `message` whose `content` is a string
// or an array of typed blocks.
const SESSION = '0b6f2c1e-1111-4222-8333-444455556666';
let clock = Date.parse('2026-01-05T10:00:00.000Z');
function claudeRecord(type: 'user' | 'assistant', content: unknown, extra: object = {}): object {
  clock += 1000;
  return {
    parentUuid: null,
    isSidechain: false,
    type,
    message: { role: type, content },
    timestamp: new Date(clock).toISOString(),
    cwd: '/work/payments',
    sessionId: SESSION,
    ...extra,
  };
}
const toolUse = (name: string, input: object): object[] => [
  { type: 'tool_use', id: `toolu_${name}`, name, input },
];

describe('claudeHandoffSession', () => {
  const transcript = jsonl([
    { type: 'queue-operation', operation: 'enqueue', sessionId: SESSION },
    claudeRecord('user', 'Add retry to the payment client'),
    claudeRecord('assistant', [{ type: 'thinking', thinking: 'private reasoning' }]),
    claudeRecord('assistant', [{ type: 'text', text: 'I will start with the client.' }]),
    claudeRecord(
      'assistant',
      toolUse('Write', { file_path: '/work/payments/retry.ts', content: 'x' }),
    ),
    claudeRecord('user', [{ type: 'tool_result', tool_use_id: 'toolu_Write', content: 'ok' }]),
    claudeRecord('assistant', toolUse('Edit', { file_path: '/work/payments/client.ts' })),
    claudeRecord('assistant', toolUse('Edit', { file_path: '/work/payments/retry.ts' })),
    claudeRecord('assistant', toolUse('NotebookEdit', { notebook_path: '/work/payments/n.ipynb' })),
    claudeRecord('assistant', toolUse('Read', { file_path: '/work/payments/README.md' })),
    claudeRecord('user', [{ type: 'text', text: 'a skill body' }], { isMeta: true }),
    claudeRecord('user', 'a subagent prompt', { isSidechain: true }),
    claudeRecord('assistant', [{ type: 'text', text: 'a subagent reply' }], { isSidechain: true }),
    claudeRecord('user', '<command-name>/clear</command-name>'),
    claudeRecord(
      'assistant',
      toolUse('TodoWrite', { todos: [{ content: 'old plan', status: 'pending' }] }),
    ),
    claudeRecord(
      'assistant',
      toolUse('TodoWrite', {
        todos: [
          { content: 'Write retry helper', status: 'completed' },
          { content: 'Wire it into the client', status: 'in_progress' },
        ],
      }),
    ),
    claudeRecord('user', [{ type: 'text', text: 'Now add a test' }], { cwd: '/work/payments/sub' }),
    claudeRecord('assistant', [{ type: 'text', text: 'Test added.' }], {
      cwd: '/work/payments/sub',
    }),
    'not json at all',
  ]);
  const session = claudeHandoffSession(transcript);

  it('names the source agent and the session', () => {
    expect(session?.source).toBe(SOURCE_TOOL.ClaudeCode);
    expect(session?.sessionId).toBe(SESSION);
  });

  it('keeps what the user typed, in order, and nothing the host injected', () => {
    expect(session?.prompts).toEqual(['Add retry to the payment client', 'Now add a test']);
  });

  it('keeps the assistant text and drops thinking, tool calls and subagent turns', () => {
    expect(session?.replies).toEqual(['I will start with the client.', 'Test added.']);
  });

  it('lists each file a write or edit tool named once, in first-touch order', () => {
    expect(session?.filesChanged).toEqual([
      '/work/payments/retry.ts',
      '/work/payments/client.ts',
      '/work/payments/n.ipynb',
    ]);
  });

  it('takes the todo list from the last time it was written', () => {
    expect(session?.todos).toEqual([
      { text: 'Write retry helper', status: 'completed' },
      { text: 'Wire it into the client', status: 'in_progress' },
    ]);
  });

  it('reports the directory the session was last in', () => {
    expect(session?.cwd).toBe('/work/payments/sub');
  });

  it('strips a reminder block the host put inside a prompt', () => {
    const reminder = '<system-reminder>\nYou are in a worktree.\n</system-reminder>';
    const withReminders = claudeHandoffSession(
      jsonl([
        claudeRecord('user', `${reminder}\n\n\nFix the flaky test`),
        claudeRecord('user', [{ type: 'text', text: reminder }]),
        claudeRecord('user', `Then ${reminder} ship it`),
      ]),
    );
    expect(withReminders?.prompts).toEqual(['Fix the flaky test', 'Then  ship it']);
  });

  it('returns nothing for a file that names no session', () => {
    expect(claudeHandoffSession('{"type":"summary"}\n')).toBeUndefined();
  });
});

// Rollout lines in the shape Codex writes: `{ timestamp, type, payload }`.
const CODEX_SESSION = '019a0000-aaaa-7bbb-8ccc-ddddeeeeffff';
function rollout(type: string, payload: object): object {
  clock += 1000;
  return { timestamp: new Date(clock).toISOString(), type, payload };
}
const message = (role: string, kind: string, text: string): object =>
  rollout('response_item', { type: 'message', role, content: [{ type: kind, text }] });

describe('codexHandoffSession', () => {
  const transcript = jsonl([
    rollout('session_meta', { id: CODEX_SESSION, cwd: '/work/ledger', cli_version: '0.0.0' }),
    message('developer', 'input_text', 'system instructions'),
    message(
      'user',
      'input_text',
      '<environment_context>\n<cwd>/work/ledger</cwd>\n</environment_context>',
    ),
    message('user', 'input_text', 'Fix the rounding bug'),
    message('assistant', 'output_text', 'Looking at the ledger module.'),
    rollout('event_msg', {
      type: 'patch_apply_begin',
      call_id: 'call_1',
      changes: { '/work/ledger/round.ts': { update: {} } },
    }),
    rollout('event_msg', {
      type: 'patch_apply_end',
      call_id: 'call_1',
      success: true,
      changes: {
        '/work/ledger/round.ts': { update: {} },
        '/work/ledger/round.test.ts': { add: {} },
      },
    }),
    rollout('response_item', {
      type: 'function_call',
      name: 'update_plan',
      call_id: 'call_2',
      arguments: JSON.stringify({
        plan: [
          { step: 'Find the bug', status: 'completed' },
          { step: 'Add a regression test', status: 'pending' },
        ],
      }),
    }),
    rollout('turn_context', { cwd: '/work/ledger/pkg', model: 'm' }),
    message('user', 'input_text', 'Also update the changelog'),
    message('assistant', 'output_text', 'Changelog updated.'),
    '{"truncated":',
  ]);
  const session = codexHandoffSession(transcript);

  it('names the source agent and the session', () => {
    expect(session?.source).toBe(SOURCE_TOOL.Codex);
    expect(session?.sessionId).toBe(CODEX_SESSION);
  });

  it('keeps what the user typed and drops the context block Codex injects', () => {
    expect(session?.prompts).toEqual(['Fix the rounding bug', 'Also update the changelog']);
  });

  it('keeps the assistant text', () => {
    expect(session?.replies).toEqual(['Looking at the ledger module.', 'Changelog updated.']);
  });

  it('lists each file a patch named once', () => {
    expect(session?.filesChanged).toEqual(['/work/ledger/round.ts', '/work/ledger/round.test.ts']);
  });

  it('takes the todo list from the last plan update', () => {
    expect(session?.todos).toEqual([
      { text: 'Find the bug', status: 'completed' },
      { text: 'Add a regression test', status: 'pending' },
    ]);
  });

  it('reports the directory the session was last in', () => {
    expect(session?.cwd).toBe('/work/ledger/pkg');
  });

  it('returns nothing for a file with no session header', () => {
    expect(codexHandoffSession(jsonl([message('user', 'input_text', 'hi')]))).toBeUndefined();
  });

  it('leaves out the files of a patch that failed', () => {
    const failed = codexHandoffSession(
      jsonl([
        rollout('session_meta', { id: CODEX_SESSION, cwd: '/work/ledger' }),
        rollout('event_msg', {
          type: 'patch_apply_begin',
          call_id: 'call_1',
          changes: { '/work/ledger/declined.ts': { update: {} } },
        }),
        rollout('event_msg', {
          type: 'patch_apply_end',
          call_id: 'call_1',
          success: false,
          changes: { '/work/ledger/declined.ts': { update: {} } },
        }),
        rollout('event_msg', {
          type: 'patch_apply_begin',
          call_id: 'call_2',
          changes: { '/work/ledger/applied.ts': { update: {} } },
        }),
        rollout('event_msg', { type: 'patch_apply_end', call_id: 'call_2', success: true }),
        rollout('event_msg', {
          type: 'patch_apply_begin',
          call_id: 'call_3',
          changes: { '/work/ledger/in-flight.ts': { update: {} } },
        }),
      ]),
    );
    expect(failed?.filesChanged).toEqual(['/work/ledger/applied.ts', '/work/ledger/in-flight.ts']);
  });

  it('keeps the session and its directory when a later session_meta names neither', () => {
    const resumed = codexHandoffSession(
      jsonl([
        rollout('session_meta', { id: CODEX_SESSION, cwd: '/work/ledger' }),
        rollout('session_meta', { cli_version: '0.0.1' }),
        message('user', 'input_text', 'Carry on'),
      ]),
    );
    expect(resumed?.sessionId).toBe(CODEX_SESSION);
    expect(resumed?.cwd).toBe('/work/ledger');
  });
});
