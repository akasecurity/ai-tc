import { SOURCE_TOOL } from '@akasecurity/schema';
import { describe, expect, it } from 'vitest';

import { buildHandoffDocument, HANDOFF_MAX_BYTES } from '../../src/handoff/document.ts';
import type { HandoffSession } from '../../src/handoff/session.ts';

// Assembled at run time so this file holds no literal secret.
const AWS_KEY = ['AKIA', 'IOSFODNN7', 'EXAMPLE'].join('');

const session: HandoffSession = {
  source: SOURCE_TOOL.ClaudeCode,
  sessionId: 'session-1',
  cwd: '/work/payments',
  prompts: ['Add retry to the payment client', 'p2', 'p3', 'p4', 'p5', 'p6', 'Now add a test'],
  replies: ['r1', 'r2', 'r3', 'Test added.'],
  filesChanged: ['/work/payments/retry.ts'],
  todos: [
    { text: 'Write retry helper', status: 'completed' },
    { text: 'Wire it into the client', status: 'in_progress' },
  ],
};
const git = { status: ' M retry.ts', diffStat: ' retry.ts | 4 ++--' };
const writtenAt = '2026-01-05T10:00:00.000Z';
const build = (over: Partial<Parameters<typeof buildHandoffDocument>[0]> = {}) =>
  buildHandoffDocument({ session, git, writtenAt, ...over });

describe('buildHandoffDocument', () => {
  it('writes its sections in a fixed order', () => {
    const { text } = build();
    const headings = text.split('\n').filter((line) => line.startsWith('## '));
    expect(headings).toEqual([
      '## Original request',
      '## Recent prompts',
      '## Files changed in the session',
      '## Git state',
      '## Open todos',
      '## Last replies from Claude Code',
      '## Before you continue',
    ]);
  });

  it('opens with the source agent, the session and its directory', () => {
    const { text } = build();
    const head = text.slice(0, text.indexOf('## Original request'));
    expect(head).toContain('# Handoff from Claude Code');
    expect(head).toContain('session-1');
    expect(head).toContain('/work/payments');
    expect(head).toContain(writtenAt);
  });

  it('quotes the first prompt and the most recent prompts word for word', () => {
    const { text } = build();
    const original = text.slice(text.indexOf('## Original request'), text.indexOf('## Recent'));
    expect(original).toContain('Add retry to the payment client');
    const recent = text.slice(text.indexOf('## Recent prompts'), text.indexOf('## Files'));
    expect(recent).toContain('Now add a test');
    expect(recent).toContain('p3');
    expect(recent).not.toContain('p2');
    expect(recent).not.toContain('Add retry to the payment client');
  });

  it('includes only the last few replies', () => {
    const { text } = build();
    const replies = text.slice(text.indexOf('## Last replies'), text.indexOf('## Before'));
    expect(replies).toContain('Test added.');
    expect(replies).toContain('r2');
    expect(replies).not.toContain('r1');
  });

  it('lists the changed files and both git reports', () => {
    const { text } = build();
    expect(text).toContain('- /work/payments/retry.ts');
    expect(text).toContain(' M retry.ts');
    expect(text).toContain(' retry.ts | 4 ++--');
  });

  it('lists the todos that are still open', () => {
    const { text } = build();
    const todos = text.slice(text.indexOf('## Open todos'), text.indexOf('## Last replies'));
    expect(todos).toContain('Wire it into the client');
    expect(todos).not.toContain('Write retry helper');
  });

  it('tells the reader to check the working tree before trusting the summary', () => {
    const { text } = build();
    expect(text.slice(text.indexOf('## Before you continue'))).toMatch(/working tree/i);
  });

  it('says so when git state could not be read', () => {
    const { text } = build({ git: undefined });
    const section = text.slice(text.indexOf('## Git state'), text.indexOf('## Open todos'));
    expect(section).toMatch(/not available/i);
  });

  it('masks a secret wherever it appears and counts it', () => {
    const { text, maskedCount } = build({
      session: {
        ...session,
        prompts: [`use the key ${AWS_KEY}`, 'next'],
        replies: [`I stored ${AWS_KEY} in the config`],
      },
    });
    expect(text).not.toContain(AWS_KEY);
    expect(maskedCount).toBe(2);
  });

  it('reports no masked values for a clean session', () => {
    expect(build().maskedCount).toBe(0);
  });

  it('drops the oldest turns first to fit the size cap', () => {
    const big = (label: string) => `${label} ${'x'.repeat(3000)}`;
    const { text } = build({
      maxBytes: 9000,
      session: {
        ...session,
        prompts: ['first ask', big('oldest-prompt'), big('middle-prompt'), big('newest-prompt')],
        replies: [big('oldest-reply'), big('newest-reply')],
      },
    });
    expect(Buffer.byteLength(text)).toBeLessThanOrEqual(9000);
    expect(text).toContain('first ask');
    expect(text).toContain('newest-prompt');
    expect(text).toContain('newest-reply');
    expect(text).not.toContain('oldest-prompt');
    expect(text).not.toContain('oldest-reply');
    expect(text).toMatch(/omitted/i);
  });

  it('still fits the cap, and keeps its closing instruction, when one turn alone is too big', () => {
    const { text } = build({
      maxBytes: 4000,
      session: { ...session, prompts: ['y'.repeat(50_000)], replies: [] },
    });
    expect(Buffer.byteLength(text)).toBeLessThanOrEqual(4000);
    expect(text).toContain('## Before you continue');
  });

  it('caps a document at 32 KB unless told otherwise', () => {
    expect(HANDOFF_MAX_BYTES).toBe(32 * 1024);
    const { text } = build({
      session: {
        ...session,
        prompts: ['a', ...Array.from({ length: 5 }, () => 'z'.repeat(20_000))],
      },
    });
    expect(Buffer.byteLength(text)).toBeLessThanOrEqual(HANDOFF_MAX_BYTES);
  });
});
