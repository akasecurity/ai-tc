import { describe, expect, it } from 'vitest';

import {
  HandoffAttributes,
  HandoffDocument,
  HandoffSession,
  HandoffSource,
  HandoffTarget,
} from '../../src/zod/handoff.ts';
import { SOURCE_TOOL } from '../../src/zod/harness-map.ts';
import { AuditEventInput } from '../../src/zod/meta.ts';

describe('HandoffSource', () => {
  it('admits the agents a session can be handed off from', () => {
    expect([...HandoffSource.options].sort()).toEqual(
      [SOURCE_TOOL.ClaudeCode, SOURCE_TOOL.Codex].sort(),
    );
  });
});

describe('HandoffTarget', () => {
  it('admits the five agents a session can be handed off to', () => {
    expect([...HandoffTarget.options].sort()).toEqual(
      [
        SOURCE_TOOL.ClaudeCode,
        SOURCE_TOOL.Codex,
        SOURCE_TOOL.Cursor,
        SOURCE_TOOL.Copilot,
        SOURCE_TOOL.Antigravity,
      ].sort(),
    );
  });

  it('refuses a tool that is no coding agent', () => {
    expect(HandoffTarget.safeParse(SOURCE_TOOL.ChatGpt).success).toBe(false);
  });
});

describe('HandoffAttributes', () => {
  const bag = {
    source_tool: SOURCE_TOOL.ClaudeCode,
    target_tool: SOURCE_TOOL.Codex,
    session_id: 'session-1',
    masked_count: 2,
    launched: true,
  };

  it('accepts a complete handoff record', () => {
    expect(HandoffAttributes.parse(bag)).toEqual(bag);
  });

  it('refuses a negative masked count', () => {
    expect(HandoffAttributes.safeParse({ ...bag, masked_count: -1 }).success).toBe(false);
  });

  it('refuses a source that cannot be handed off from', () => {
    expect(HandoffAttributes.safeParse({ ...bag, source_tool: SOURCE_TOOL.Cursor }).success).toBe(
      false,
    );
  });
});

describe('the handoff audit event', () => {
  it('is an audit event type', () => {
    const event = {
      id: 'handoff-1',
      eventType: 'handoff',
      startedAt: '2026-01-02T03:04:05.000Z',
    };
    expect(AuditEventInput.safeParse(event).success).toBe(true);
  });
});

describe('HandoffSession', () => {
  const session = {
    source: SOURCE_TOOL.Codex,
    sessionId: 'session-1',
    prompts: ['Add retry'],
    replies: [],
    filesChanged: ['/work/a.ts'],
    todos: [{ text: 'Wire it in', status: 'pending' }],
  };

  it('accepts a session that names no directory', () => {
    expect(HandoffSession.parse(session)).toEqual(session);
  });

  it('refuses a session without an id', () => {
    expect(HandoffSession.safeParse({ ...session, sessionId: '' }).success).toBe(false);
  });

  it('refuses a session from an agent that cannot be handed off from', () => {
    expect(HandoffSession.safeParse({ ...session, source: SOURCE_TOOL.Cursor }).success).toBe(
      false,
    );
  });
});

describe('HandoffDocument', () => {
  it('refuses a negative masked count', () => {
    expect(HandoffDocument.safeParse({ text: 'x', maskedCount: -1 }).success).toBe(false);
    expect(HandoffDocument.safeParse({ text: 'x', maskedCount: 0 }).success).toBe(true);
  });
});
