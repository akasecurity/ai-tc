import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { AssistantUsageRecord, UserPromptRecord } from '../../src/history/transcripts.ts';
import { iterateHistory, iterateUsage } from '../../src/history/transcripts.ts';

// A representative transcript: a string-content prompt, an array-content prompt
// (text + image), an assistant turn (thinking + text + tool_use), a tool_result
// user turn, an out-of-window record, plus metadata and a malformed line.
const TRANSCRIPT = [
  JSON.stringify({ type: 'ai-title', aiTitle: 'x', sessionId: 's' }),
  JSON.stringify({
    type: 'user',
    timestamp: '2026-06-20T10:00:00.000Z',
    message: { role: 'user', content: 'hello with SECRET_MARKER' },
  }),
  JSON.stringify({
    type: 'user',
    timestamp: '2026-06-20T10:01:00.000Z',
    message: {
      role: 'user',
      content: [
        { type: 'text', text: 'array prompt text' },
        { type: 'image', source: {} },
      ],
    },
  }),
  JSON.stringify({
    type: 'assistant',
    timestamp: '2026-06-20T10:02:00.000Z',
    message: {
      role: 'assistant',
      content: [
        { type: 'thinking', thinking: 'private chain of thought' },
        { type: 'text', text: 'assistant reply here' },
        { type: 'tool_use', name: 'Bash', input: { command: 'echo hi' } },
      ],
    },
  }),
  JSON.stringify({
    type: 'user',
    timestamp: '2026-06-20T10:03:00.000Z',
    message: { role: 'user', content: [{ type: 'tool_result', content: 'tool output' }] },
  }),
  JSON.stringify({
    type: 'user',
    timestamp: '2020-01-01T00:00:00.000Z',
    message: { role: 'user', content: 'ancient prompt' },
  }),
  '{ not json',
].join('\n');

// The real `usage` shape from a transcript — kept verbatim so the parser's
// passthrough of the whole bag is exercised, not a trimmed stand-in.
const REAL_USAGE = {
  input_tokens: 8424,
  cache_creation_input_tokens: 7420,
  cache_read_input_tokens: 11404,
  output_tokens: 1202,
  server_tool_use: { web_search_requests: 0, web_fetch_requests: 0 },
  service_tier: 'standard',
  cache_creation: { ephemeral_1h_input_tokens: 7420, ephemeral_5m_input_tokens: 0 },
  inference_geo: 'not_available',
  iterations: [{ input_tokens: 8424, output_tokens: 1202 }],
  speed: 'standard',
};

// A representative usage-bearing transcript: a real user prompt, an assistant
// reply carrying real `message.usage`, a tool-result user record (which still
// carries the turn's promptId), a `<synthetic>` assistant record, a zero-usage
// assistant record, an assistant record with no usage at all, a non-message
// metadata line, and a malformed line.
const USAGE_TRANSCRIPT = [
  JSON.stringify({ type: 'ai-title', aiTitle: 'x', sessionId: 's1' }),
  JSON.stringify({
    type: 'user',
    uuid: 'u-prompt',
    promptId: 'prompt-1',
    timestamp: '2026-06-20T10:00:00.000Z',
    message: { role: 'user', content: 'hello' },
  }),
  JSON.stringify({
    type: 'assistant',
    uuid: 'a-1',
    parentUuid: 'u-prompt',
    sessionId: 's1',
    cwd: '/Users/me/project',
    version: '1.2.3',
    gitBranch: 'main',
    entrypoint: 'cli',
    timestamp: '2026-06-20T10:00:05.000Z',
    message: { role: 'assistant', id: 'msg_abc', model: 'claude-opus-4-1', usage: REAL_USAGE },
  }),
  // tool-result user record: type:user, fresh uuid, SAME promptId as the prompt.
  JSON.stringify({
    type: 'user',
    uuid: 'u-toolresult',
    promptId: 'prompt-1',
    timestamp: '2026-06-20T10:00:06.000Z',
    message: { role: 'user', content: [{ type: 'tool_result', content: 'tool output' }] },
  }),
  // <synthetic> model → skipped even though it has a usage block.
  JSON.stringify({
    type: 'assistant',
    uuid: 'a-synth',
    sessionId: 's1',
    timestamp: '2026-06-20T10:00:07.000Z',
    message: {
      role: 'assistant',
      id: 'msg_synth',
      model: '<synthetic>',
      usage: { input_tokens: 5, output_tokens: 9 },
    },
  }),
  // all-zero usage (no cache either) → skipped.
  JSON.stringify({
    type: 'assistant',
    uuid: 'a-zero',
    sessionId: 's1',
    timestamp: '2026-06-20T10:00:08.000Z',
    message: {
      role: 'assistant',
      id: 'msg_zero',
      model: 'claude-opus-4-1',
      usage: { input_tokens: 0, output_tokens: 0 },
    },
  }),
  // no usage block at all → skipped.
  JSON.stringify({
    type: 'assistant',
    uuid: 'a-nousage',
    sessionId: 's1',
    timestamp: '2026-06-20T10:00:09.000Z',
    message: { role: 'assistant', id: 'msg_nousage', model: 'claude-opus-4-1', content: [] },
  }),
  '{ not json',
].join('\n');

describe('iterateHistory', () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'aka-transcripts-'));
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('walks every project, applies the window, and ignores non-jsonl / unreadable', () => {
    const projectDir = join(root, '-Users-me-project');
    mkdirSync(projectDir, { recursive: true });
    writeFileSync(join(projectDir, 'session.jsonl'), TRANSCRIPT);
    writeFileSync(join(projectDir, 'notes.txt'), 'ignored');

    // Anchor "now" a few days after the recent (2026-06-20) records.
    const now = Date.parse('2026-06-25T00:00:00.000Z');
    // Wide window → the three 2026 messages, not the 2020 one.
    const wide = [...iterateHistory({ dir: root, windowDays: 365, now })];
    expect(wide.map((m) => m.text)).toEqual([
      'hello with SECRET_MARKER',
      'array prompt text',
      'assistant reply here',
    ]);

    // Tiny window (1 day, cutoff 2026-06-24) → nothing recent enough.
    expect([...iterateHistory({ dir: root, windowDays: 1, now })]).toHaveLength(0);
  });

  it('yields nothing when the transcripts dir is absent (fail-open)', () => {
    expect([...iterateHistory({ dir: join(root, 'does-not-exist') })]).toHaveLength(0);
  });
});

// Self-contamination guard: the backfill must never re-scan AKA's OWN setup
// session (whose transcript carries the wizard's masked posture/values), or a
// self-scan loop records the masked values as fresh "findings" on the next
// backfill. Two id-based / time-window bounds (never a content heuristic): skip
// the *.jsonl whose basename is the current session id, and drop messages at/after
// the setup-start cutoff.
describe('iterateHistory self-contamination guard', () => {
  let root: string;
  const now = Date.parse('2026-06-25T00:00:00.000Z');
  const msg = (ts: string, text: string): string =>
    JSON.stringify({ type: 'user', timestamp: ts, message: { role: 'user', content: text } });

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'aka-guard-'));
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('excludes the transcript whose basename matches excludeSessionId, keeps other sessions', () => {
    const projectDir = join(root, '-Users-me-project');
    mkdirSync(projectDir, { recursive: true });
    // The current session's file (its own masked wizard output) and a real,
    // unrelated pre-install session — both well within the window.
    writeFileSync(
      join(projectDir, 'aka-setup-abc.jsonl'),
      msg('2026-06-20T10:00:00.000Z', 'current session masked posture'),
    );
    writeFileSync(
      join(projectDir, 'other-xyz.jsonl'),
      msg('2026-06-20T10:00:00.000Z', 'real pre-install history'),
    );

    // Without exclusion: both sessions are scanned (baseline sanity).
    const all = [...iterateHistory({ dir: root, windowDays: 365, now })].map((m) => m.text);
    expect(all).toContain('current session masked posture');
    expect(all).toContain('real pre-install history');

    // With exclusion: the current session's file is skipped entirely; a user's
    // genuine history is still fully scanned.
    const guarded = [
      ...iterateHistory({ dir: root, windowDays: 365, now, excludeSessionId: 'aka-setup-abc' }),
    ].map((m) => m.text);
    expect(guarded).toEqual(['real pre-install history']);
  });

  it('drops messages at/after the setup-start cutoff (beforeMs), keeps older ones', () => {
    const projectDir = join(root, '-Users-me-project');
    mkdirSync(projectDir, { recursive: true });
    writeFileSync(
      join(projectDir, 's.jsonl'),
      [
        msg('2026-06-20T10:00:00.000Z', 'pre-install leak'),
        msg('2026-06-23T10:00:00.000Z', 'post-install wizard output'),
      ].join('\n'),
    );

    const cutoff = Date.parse('2026-06-22T00:00:00.000Z'); // setup-start
    const bounded = [...iterateHistory({ dir: root, windowDays: 365, now, beforeMs: cutoff })].map(
      (m) => m.text,
    );
    expect(bounded).toEqual(['pre-install leak']);
  });
});

describe('iterateUsage', () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'aka-usage-'));
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('walks every project and yields usage records, ignoring non-jsonl / unreadable', () => {
    const projectDir = join(root, '-Users-me-project');
    mkdirSync(projectDir, { recursive: true });
    writeFileSync(join(projectDir, 'session.jsonl'), USAGE_TRANSCRIPT);
    writeFileSync(join(projectDir, 'notes.txt'), 'ignored');

    // Fixed `now` so the default retention window is deterministic against the
    // fixture's 2026-06-20 timestamps (not the wall clock).
    const records = [...iterateUsage({ dir: root, now: Date.parse('2026-06-25T00:00:00.000Z') })];
    const assistants = records.filter((r): r is AssistantUsageRecord => r.kind === 'assistant');
    const users = records.filter((r): r is UserPromptRecord => r.kind === 'user');
    expect(assistants.map((r) => r.messageId)).toEqual(['msg_abc']);
    expect(users.map((r) => r.promptId)).toEqual(['prompt-1', 'prompt-1']);
  });

  it('bounds the backfill to the retention window — out-of-window records are dropped', () => {
    const projectDir = join(root, '-Users-me-project');
    mkdirSync(projectDir, { recursive: true });
    writeFileSync(join(projectDir, 'session.jsonl'), USAGE_TRANSCRIPT);

    // `now` is > 30d after the fixture's 2026-06-20 records → all filtered out, so the
    // /aka:setup backfill never re-parses a heavy user's months-old history.
    const inWindow = [...iterateUsage({ dir: root, now: Date.parse('2026-06-25T00:00:00.000Z') })];
    const outOfWindow = [
      ...iterateUsage({ dir: root, now: Date.parse('2026-08-15T00:00:00.000Z') }),
    ];
    expect(inWindow.length).toBeGreaterThan(0);
    expect(outOfWindow).toHaveLength(0);
  });

  it('yields nothing when the transcripts dir is absent (fail-open)', () => {
    expect([...iterateUsage({ dir: join(root, 'does-not-exist') })]).toHaveLength(0);
  });
});
