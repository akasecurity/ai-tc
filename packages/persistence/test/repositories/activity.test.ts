import type { DatabaseSync, SQLInputValue } from 'node:sqlite';

import type { LlmCallAttributes, TokenRollup } from '@akasecurity/schema';
import {
  ACTIVITY_SPARKLINE_BUCKETS,
  buildTokenReports,
  defaultCostModel,
  HARNESS,
} from '@akasecurity/schema';
import { beforeEach, describe, expect, it } from 'vitest';

import type { LocalDatabase } from '../../src/database.ts';
import {
  LIVE_ACTIVITY_WINDOW_MS,
  SqliteActivityRepository,
} from '../../src/repositories/activity.ts';
import { purgeSampleData } from '../../src/sample-purge.ts';
import { seedSampleFixtures } from '../../src/test-fixtures/index.ts';
import type { RecordedQuery } from '../helpers/query-plans.ts';
import { recordingConnection } from '../helpers/query-plans.ts';
import { useTempStore } from '../helpers/temp-store.ts';

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
// A fixed midday UTC clock so the "today" window (queried with tz='UTC') is
// deterministic: [2026-06-29T00:00Z, 2026-06-30T00:00Z).
const NOW = Date.parse('2026-06-29T12:00:00.000Z');

const store = useTempStore('aka-activity-', { migrated: true });
let db: LocalDatabase;
let raw: DatabaseSync;

beforeEach(() => {
  db = store.open();
  // A second raw connection: fixtures are inserted through it and the repo under
  // test binds to it with the fixed clock (the facade's own repo uses wall time).
  raw = store.openRaw();
});

function activity(now: () => number = () => NOW): SqliteActivityRepository {
  return new SqliteActivityRepository(raw, now);
}

function insertSession(opts: {
  id: string;
  startedAt: number;
  endedAt?: number | null;
  attributes?: Record<string, unknown> | null;
  title?: string;
}): void {
  raw
    .prepare(
      `INSERT INTO audit_events (id, event_type, started_at, ended_at, content, attributes)
       VALUES (?, 'session', ?, ?, ?, ?)`,
    )
    .run(
      opts.id,
      opts.startedAt,
      opts.endedAt ?? null,
      opts.title ?? 'Session',
      opts.attributes === null ? null : JSON.stringify(opts.attributes ?? {}),
    );
}

function insertEvent(opts: {
  id: string;
  sessionId: string;
  type: string;
  startedAt: number;
  endedAt?: number | null;
  title?: string;
  attributes?: Record<string, unknown>;
}): void {
  raw
    .prepare(
      `INSERT INTO audit_events (id, root_session_id, event_type, started_at, ended_at, content, attributes)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      opts.id,
      opts.sessionId,
      opts.type,
      opts.startedAt,
      opts.endedAt ?? null,
      opts.title ?? '',
      JSON.stringify(opts.attributes ?? {}),
    );
}

function insertFinding(opts: { id: string; auditEventId: string }): void {
  raw
    .prepare(
      `INSERT OR IGNORE INTO inspection_definitions (id, rule_id, name, category, severity, definition, version)
       VALUES ('def1', 'rule.secret', 'Secret', 'secret', 'critical', '{}', '1')`,
    )
    .run();
  raw
    .prepare(
      `INSERT INTO inspection_findings
         (id, audit_event_id, inspection_definition_id, span_start, span_end, masked_match, action_taken, confidence)
       VALUES (?, ?, 'def1', 0, 1, '••', 'redact', 1)`,
    )
    .run(opts.id, opts.auditEventId);
}

// A fully-populated session "A" today (active/open), used across the detail tests.
function seedSessionA(): void {
  insertSession({
    id: 'A',
    startedAt: NOW,
    endedAt: null,
    title: 'Add idempotency keys',
    attributes: {
      harness: 'claudecode',
      project: 'payments-api',
      repo: 'globex/payments-api',
      branches: ['feat/idempotency', 'main'],
      host: 'globex-mbp.local',
      cwd: '~/code/payments-api',
      models: ['claude-sonnet-4-6'],
      version: 'Claude Code 2.1.4',
      files: ['src/charge.ts'],
    },
  });
  insertEvent({ id: 'A1', sessionId: 'A', type: 'prompt', startedAt: NOW + 1000, title: 'p1' });
  insertEvent({ id: 'A2', sessionId: 'A', type: 'prompt', startedAt: NOW + 2000, title: 'p2' });
  insertEvent({
    id: 'A3',
    sessionId: 'A',
    type: 'tool_call',
    startedAt: NOW + 3000,
    attributes: { tool: 'Read' },
  });
  insertEvent({
    id: 'A4',
    sessionId: 'A',
    type: 'tool_call',
    startedAt: NOW + 4000,
    attributes: { tool: 'Read' },
  });
  insertEvent({
    id: 'A5',
    sessionId: 'A',
    type: 'tool_call',
    startedAt: NOW + 5000,
    attributes: { tool: 'Bash' },
  });
  insertEvent({
    id: 'A6',
    sessionId: 'A',
    type: 'llm_call',
    startedAt: NOW + 6000,
    attributes: {
      model: 'claude-sonnet-4-6',
      provider: 'anthropic',
      input_tokens: 1000,
      output_tokens: 200,
      cache_creation_input_tokens: 50,
      cache_read_input_tokens: 800,
    },
  });
  insertEvent({
    id: 'A7',
    sessionId: 'A',
    type: 'detection',
    startedAt: NOW + 7000,
    title: 'Redacted Postgres connection string',
    attributes: {
      detail: 'secret masked',
      severity: 'critical',
      link: 'detections',
      targetId: 'fnd1',
    },
  });
  insertFinding({ id: 'f1', auditEventId: 'A7' });
  insertEvent({
    id: 'A8',
    sessionId: 'A',
    type: 'share',
    startedAt: NOW + 8000,
    attributes: { destination: 'newrelic.com', link: 'shares' },
  });
  insertEvent({
    id: 'A9',
    sessionId: 'A',
    type: 'share',
    startedAt: NOW + 9000,
    attributes: { destination: 'vault.globex.com', link: 'shares', internal: true },
  });
  insertEvent({ id: 'A10', sessionId: 'A', type: 'commit', startedAt: NOW + 10_000, title: 'c1' });
}

describe('stats', () => {
  it('counts today sessions/live/tools/findings/egress in the tz window', async () => {
    seedSessionA();
    // Session B today, completed.
    insertSession({
      id: 'B',
      startedAt: NOW - HOUR_MS,
      endedAt: NOW - HOUR_MS / 2,
      attributes: { harness: 'cursor', project: 'matching-core' },
    });
    insertEvent({
      id: 'B1',
      sessionId: 'B',
      type: 'tool_call',
      startedAt: NOW - HOUR_MS + 1000,
      attributes: { tool: 'Grep' },
    });
    insertEvent({
      id: 'B2',
      sessionId: 'B',
      type: 'share',
      startedAt: NOW - HOUR_MS + 2000,
      attributes: { destination: 'newrelic.com' },
    });
    // Session C is 10 days old and closed — excluded from every "today" counter.
    insertSession({
      id: 'C',
      startedAt: NOW - 10 * DAY_MS,
      endedAt: NOW - 10 * DAY_MS + HOUR_MS,
      attributes: { harness: 'codex' },
    });
    insertEvent({
      id: 'C1',
      sessionId: 'C',
      type: 'tool_call',
      startedAt: NOW - 10 * DAY_MS,
      attributes: { tool: 'Read' },
    });

    const stats = await activity().stats('UTC');
    expect(stats.sessionsToday).toBe(2); // A + B
    expect(stats.liveNow).toBe(1); // A is open
    expect(stats.toolCallsToday).toBe(4); // A: 3, B: 1
    expect(stats.findingsToday).toBe(1); // A7's finding
    expect(stats.egressToday).toBe(2); // distinct {newrelic.com, vault.globex.com}
  });

  it('counts a session started before today that is active today', async () => {
    // Running since yesterday, with a prompt today: live now, so active today too.
    insertSession({ id: 'Y', startedAt: NOW - DAY_MS, attributes: {} });
    insertEvent({ id: 'Y1', sessionId: 'Y', type: 'prompt', startedAt: NOW });
    // Started before today, active only before today.
    insertSession({ id: 'Z', startedAt: NOW - DAY_MS, attributes: {} });
    insertEvent({ id: 'Z1', sessionId: 'Z', type: 'prompt', startedAt: NOW - DAY_MS + 1 });
    // Started before today, with only bookkeeping today, outside the live window.
    insertSession({ id: 'K', startedAt: NOW - DAY_MS, attributes: {} });
    insertEvent({ id: 'K1', sessionId: 'K', type: 'prompt', startedAt: NOW - DAY_MS + 1 });
    insertEvent({ id: 'K2', sessionId: 'K', type: 'hook', startedAt: NOW - 2 * HOUR_MS });
    insertEvent({ id: 'K3', sessionId: 'K', type: 'capture_status', startedAt: NOW - 2 * HOUR_MS });
    insertEvent({ id: 'K4', sessionId: 'K', type: 'config_scan', startedAt: NOW - 2 * HOUR_MS });
    const stats = await activity().stats('UTC');
    expect(stats.sessionsToday).toBe(1);
    expect(stats.liveNow).toBe(1);
  });

  it('counts a session whose only work today is a tool call that crossed midnight', async () => {
    const midnight = Date.parse('2026-06-29T00:00:00.000Z');
    insertSession({ id: 'M', startedAt: midnight - 2 * HOUR_MS, attributes: {} });
    insertEvent({ id: 'M1', sessionId: 'M', type: 'prompt', startedAt: midnight - 2 * HOUR_MS });
    insertEvent({
      id: 'M2',
      sessionId: 'M',
      type: 'tool_call',
      startedAt: midnight - 10 * 60_000,
      endedAt: midnight + 5 * 60_000,
      attributes: { tool: 'Bash' },
    });
    const stats = await activity(() => midnight + 10 * 60_000).stats('UTC');
    expect(stats.liveNow).toBe(1);
    expect(stats.sessionsToday).toBe(1);
  });

  it('a hook alone neither re-arms liveNow nor makes a session active today', async () => {
    insertSession({ id: 'H', startedAt: NOW - DAY_MS, attributes: {} });
    insertEvent({ id: 'H1', sessionId: 'H', type: 'prompt', startedAt: NOW - DAY_MS + 1 });
    insertEvent({ id: 'H2', sessionId: 'H', type: 'hook', startedAt: NOW });
    const stats = await activity().stats('UTC');
    expect(stats.liveNow).toBe(0);
    expect(stats.sessionsToday).toBe(0);
  });

  it('counts a bare-attribute session row too (defensive defaults)', async () => {
    // No harness attribute — but real activity, so it counts.
    insertSession({ id: 'D', startedAt: NOW, attributes: {} });
    insertEvent({ id: 'D1', sessionId: 'D', type: 'prompt', startedAt: NOW });
    const stats = await activity().stats('UTC');
    expect(stats.sessionsToday).toBe(1);
    expect(stats.liveNow).toBe(1); // open + just started → within the live window
  });

  it('sessionsToday ignores zero-activity sessions; liveNow still sees them', async () => {
    // A background `claude` launch: root + bookkeeping children only. It must
    // not inflate "Sessions today" — but a just-opened session that has not
    // produced activity YET is still legitimately live, so liveNow keeps it.
    insertSession({ id: 'G', startedAt: NOW, attributes: {} });
    insertEvent({ id: 'G1', sessionId: 'G', type: 'config_scan', startedAt: NOW });
    insertEvent({ id: 'G2', sessionId: 'G', type: 'hook', startedAt: NOW + 1 });
    const stats = await activity().stats('UTC');
    expect(stats.sessionsToday).toBe(0);
    expect(stats.liveNow).toBe(1);
  });

  it('excludes an idle open session from liveNow (no session-end writer)', async () => {
    // Open (ended_at null) but last activity is hours past the live window: the
    // local store never stamps ended_at, so this MUST NOT read as live.
    insertSession({ id: 'S', startedAt: NOW - 5 * HOUR_MS, attributes: {} });
    insertEvent({
      id: 'S1',
      sessionId: 'S',
      type: 'tool_call',
      startedAt: NOW - 4 * HOUR_MS,
      attributes: { tool: 'Read' },
    });
    const stats = await activity().stats('UTC');
    expect(stats.liveNow).toBe(0);
  });

  it('a capture status alone does not re-arm liveNow', async () => {
    // A browser tab relays its status on every load and again on unload,
    // whether or not anyone typed — so the unload report alone used to re-arm
    // a thirty-minute live window for a session `listSessions({ excludeEmpty:
    // true })` and `sessionsToday` both leave out. The Activity page then read
    // "Live now: 1" with no matching row in the list beneath it.
    //
    // The root is OLD, so the session-started branch cannot be what answers
    // here — only a descendant can, which is what makes this case about the
    // descendant branches.
    insertSession({ id: 'W', startedAt: NOW - 5 * HOUR_MS, attributes: {} });
    insertEvent({ id: 'W1', sessionId: 'W', type: 'capture_status', startedAt: NOW });

    expect((await activity().stats('UTC')).liveNow).toBe(0);

    // The positive control, on the SAME old root: a real descendant inside the
    // window does make it live, so the zero above is about the event type
    // rather than about the window or the root's age.
    insertEvent({ id: 'W2', sessionId: 'W', type: 'prompt', startedAt: NOW });
    expect((await activity().stats('UTC')).liveNow).toBe(1);
  });

  it('counts a session whose last activity is exactly on the window edge (>=)', async () => {
    // Last activity at precisely now − window: the boundary is inclusive.
    insertSession({ id: 'S', startedAt: NOW - 2 * HOUR_MS, attributes: {} });
    insertEvent({
      id: 'S1',
      sessionId: 'S',
      type: 'tool_call',
      startedAt: NOW - LIVE_ACTIVITY_WINDOW_MS,
      attributes: { tool: 'Read' },
    });
    const stats = await activity().stats('UTC');
    expect(stats.liveNow).toBe(1);
  });

  it('keeps a session live off a long event that ENDED recently, not its start', async () => {
    // One long-running event: started well outside the window, but its end is
    // inside it — folding ended_at keeps the session live mid-/just-post-work.
    insertSession({ id: 'S', startedAt: NOW - 2 * HOUR_MS, attributes: {} });
    insertEvent({
      id: 'S1',
      sessionId: 'S',
      type: 'tool_call',
      startedAt: NOW - 90 * 60_000, // 90m ago — start alone would be stale
      endedAt: NOW - 60_000, // finished 1m ago
      attributes: { tool: 'Bash' },
    });
    const stats = await activity().stats('UTC');
    expect(stats.liveNow).toBe(1);
  });
});

describe('listSessions', () => {
  beforeEach(() => {
    seedSessionA();
    insertSession({
      id: 'B',
      startedAt: NOW - HOUR_MS,
      endedAt: NOW - HOUR_MS / 2,
      attributes: { harness: 'cursor', project: 'matching-core' },
    });
    insertSession({
      id: 'C',
      startedAt: NOW - 10 * DAY_MS,
      endedAt: NOW - 10 * DAY_MS + HOUR_MS,
      attributes: { harness: 'codex' },
    });
  });

  it('returns session summaries most-recent-first', async () => {
    const res = await activity().listSessions({ limit: 50 });
    expect(res.items.map((s) => s.id)).toEqual(['A', 'B', 'C']);
    expect(res.nextCursor).toBeNull();
    const a = res.items[0];
    expect(a?.harness).toBe('claudecode');
    expect(a?.status).toBe('active');
    expect(a?.endedAt).toBeNull();
    expect(a?.turns).toBe(2);
    expect(a?.findings).toBe(1);
    expect(a?.shares).toBe(2);
  });

  it('includes a bare session row with defensive defaults', async () => {
    // No harness/title attributes — the list must still render these rows
    // (`harness ?? 'claudecode'`), not hide them.
    insertSession({ id: 'Z', startedAt: NOW - 2 * HOUR_MS, attributes: {}, title: 'bare' });
    const res = await activity().listSessions({ limit: 50 });
    const z = res.items.find((s) => s.id === 'Z');
    expect(z).toBeDefined();
    expect(z?.harness).toBe('claudecode');
    expect(z?.title).toBe('bare');
  });

  it('reports an idle open session as completed at its last activity', async () => {
    // No ended_at, but its newest event is well outside the live window — the
    // summary is completed and its endedAt is imputed to that last activity, so
    // the row shows a finite duration instead of an ever-growing "· live".
    insertSession({ id: 'S', startedAt: NOW - 5 * HOUR_MS, attributes: { harness: 'claudecode' } });
    insertEvent({
      id: 'S1',
      sessionId: 'S',
      type: 'tool_call',
      startedAt: NOW - 4 * HOUR_MS,
      attributes: { tool: 'Read' },
    });
    const res = await activity().listSessions({ limit: 50 });
    const s = res.items.find((x) => x.id === 'S');
    expect(s?.status).toBe('completed');
    expect(s?.endedAt).toBe(new Date(NOW - 4 * HOUR_MS).toISOString());
  });

  it('filters by harness', async () => {
    const res = await activity().listSessions({ limit: 50, harness: ['cursor'] });
    expect(res.items.map((s) => s.id)).toEqual(['B']);
  });

  it('filters by claudecode and matches BARE (harness-less) rows too', async () => {
    // A bare root (no $.harness) renders as claudecode via the read-side default;
    // the filter must agree, else "filter by claude-code" hides every real
    // (historically harness-less) session even though they all show as claudecode.
    insertSession({ id: 'Z', startedAt: NOW - 3 * HOUR_MS, attributes: {} });
    const res = await activity().listSessions({ limit: 50, harness: ['claudecode'] });
    // A (explicit claudecode) + Z (bare → claudecode); NOT B (cursor) / C (codex).
    expect(res.items.map((s) => s.id).sort()).toEqual(['A', 'Z']);
  });

  it('surfaces a claudeai root as claudeai, not the claudecode default', async () => {
    // 'claudeai' is a Harness enum member — the read-side validation must pass
    // it through rather than coalesce it to the claudecode fail-open.
    insertSession({ id: 'W', startedAt: NOW - 2 * HOUR_MS, attributes: { harness: 'claudeai' } });
    const res = await activity().listSessions({ limit: 50 });
    expect(res.items.find((s) => s.id === 'W')?.harness).toBe('claudeai');

    const filtered = await activity().listSessions({ limit: 50, harness: ['claudeai'] });
    expect(filtered.items.map((s) => s.id)).toEqual(['W']);
  });

  // The read side and the filter rescue DIFFERENT things, and this pins the gap
  // rather than asserting it away. `toHarness` rescues any value the enum
  // rejects; the filter's `coalesce` rescues only NULL. So a root carrying an
  // off-enum harness renders as the default and is offered in the facets under
  // it, then returns nothing when that facet is selected.
  //
  // No writer in this repo produces such a value today — every handleSessionStart
  // caller passes a mapped tool, and `tool` is now typed to the wire vocabulary —
  // so this documents reachable-by-construction behaviour, not a live bug. It is
  // here so that closing it (normalising in SQL) is a deliberate edit that has to
  // come back and change this case.
  it('renders an off-enum harness as the default but does not match its filter', async () => {
    // 'cli' is a SOURCE_TOOL member with no harness counterpart, which is exactly
    // what harnessFromTool would pass through unmapped.
    insertSession({ id: 'X', startedAt: NOW - HOUR_MS, attributes: { harness: 'cli' } });

    const listed = await activity().listSessions({ limit: 50 });
    expect(listed.items.find((s) => s.id === 'X')?.harness).toBe(HARNESS.ClaudeCode);

    const filtered = await activity().listSessions({
      limit: 50,
      harness: [HARNESS.ClaudeCode],
    });
    expect(filtered.items.find((s) => s.id === 'X')).toBeUndefined();
  });

  it('matches q against a descendant event detail', async () => {
    const res = await activity().listSessions({ limit: 50, q: 'masked' });
    expect(res.items.map((s) => s.id)).toEqual(['A']);
  });

  // REGRESSION. The descendant arm searched `$.detail` alone, and a `tool_call`
  // carries none — its searchable text is `$.target`, and it has no `content`
  // either — so a search for a Bash command or a fetched url matched nothing,
  // on rows the timeline was rendering that very text for (TIMELINE_COLUMNS
  // coalesces the same two fields). The case above cannot see this: it searches
  // a `detection` row, which DOES carry `$.detail`.
  it('matches q against a tool_call target, which the timeline shows as its detail', async () => {
    // A REALISTIC tool_call: no `content`, no `$.detail`, its searchable text in
    // `$.target` — the masked Bash command / WebFetch url the reconciler writes.
    insertEvent({
      id: 'B9',
      sessionId: 'B',
      type: 'tool_call',
      startedAt: NOW - HOUR_MS + 3000,
      attributes: { tool_name: 'Bash', target: 'rg --files-with-matches needle-token' },
    });

    const res = await activity().listSessions({ limit: 50, q: 'needle-token' });
    expect(res.items.map((s) => s.id)).toEqual(['B']);

    // The same row through the read that RENDERS it, so the search and the view
    // are pinned to each other rather than each to a literal of its own.
    const session = await activity().getSession('B');
    expect(session?.events.find((e) => e.id === 'B9')?.detail).toContain('needle-token');
  });

  it('matches q against a commit sha and kind, which the timeline shows', async () => {
    insertEvent({
      id: 'B10',
      sessionId: 'B',
      type: 'git_commit',
      startedAt: NOW - HOUR_MS + 3000,
      attributes: { commit: 'c0ffee12'.repeat(5), kind: 'cherry_pick' },
    });

    const byTitle = await activity().listSessions({ limit: 50, q: 'Commit c0ffee12c' });
    expect(byTitle.items.map((s) => s.id)).toEqual(['B']);
    const bySha = await activity().listSessions({ limit: 50, q: 'c0ffee12c' });
    expect(bySha.items.map((s) => s.id)).toEqual(['B']);
    const byFullSha = await activity().listSessions({ limit: 50, q: 'c0ffee12'.repeat(5) });
    expect(byFullSha.items.map((s) => s.id)).toEqual(['B']);
    const byKind = await activity().listSessions({ limit: 50, q: 'cherry_pick' });
    expect(byKind.items.map((s) => s.id)).toEqual(['B']);

    const session = await activity().getSession('B');
    expect(session?.events.find((e) => e.id === 'B10')).toMatchObject({
      title: 'Commit c0ffee12c',
      detail: 'cherry_pick',
    });
  });

  it('matches q against a refused model and its seam, which the timeline shows', async () => {
    insertEvent({
      id: 'B11',
      sessionId: 'B',
      type: 'model_refusal',
      startedAt: NOW - HOUR_MS + 3000,
      attributes: { model: 'refused-model-x', refusal_seam: 'seam-y' },
    });

    const byTitle = await activity().listSessions({
      limit: 50,
      q: 'Model refused: refused-model-x',
    });
    expect(byTitle.items.map((s) => s.id)).toEqual(['B']);
    const byModel = await activity().listSessions({ limit: 50, q: 'refused-model' });
    expect(byModel.items.map((s) => s.id)).toEqual(['B']);
    const bySeam = await activity().listSessions({ limit: 50, q: 'seam-y' });
    expect(bySeam.items.map((s) => s.id)).toEqual(['B']);

    const session = await activity().getSession('B');
    expect(session?.events.find((e) => e.id === 'B11')).toMatchObject({
      title: 'Model refused: refused-model-x',
      detail: 'seam-y',
    });
  });

  it('does not match q against commit or model keys on other event types', async () => {
    insertEvent({
      id: 'B12',
      sessionId: 'B',
      type: 'tool_call',
      startedAt: NOW - HOUR_MS + 3000,
      attributes: {
        tool_name: 'Bash',
        commit: 'hidden-commit',
        kind: 'hidden-kind',
        model: 'hidden-model',
        refusal_seam: 'hidden-seam',
      },
    });

    const res = await activity().listSessions({ limit: 50, q: 'hidden-' });
    expect(res.items).toEqual([]);
  });

  it('filters by from lower bound', async () => {
    const res = await activity().listSessions({
      limit: 50,
      from: new Date(NOW - 2 * DAY_MS).toISOString(),
    });
    expect(res.items.map((s) => s.id)).toEqual(['A', 'B']);
  });

  it('keyset-paginates and resumes from the cursor', async () => {
    const first = await activity().listSessions({ limit: 1 });
    expect(first.items.map((s) => s.id)).toEqual(['A']);
    expect(first.nextCursor).not.toBeNull();

    const second = await activity().listSessions({ limit: 1, cursor: first.nextCursor ?? '' });
    expect(second.items.map((s) => s.id)).toEqual(['B']);
  });

  it('restarts from the top on a stale/undecodable cursor', async () => {
    const res = await activity().listSessions({ limit: 1, cursor: 'not-a-cursor' });
    expect(res.items.map((s) => s.id)).toEqual(['A']);
  });
});

// A "ghost": the root the plugin's SessionStart hook records for a background
// `claude` launch that never produces any activity — its only children are
// bookkeeping rows (config scan, hooks). On real stores these outnumber real
// sessions, so the list query can exclude them and always reports how many
// matched, letting the UI collapse them behind a toggle.
describe('listSessions — zero-activity sessions', () => {
  function insertGhost(id: string, startedAt: number): void {
    insertSession({ id, startedAt, attributes: {} });
    insertEvent({ id: `${id}-scan`, sessionId: id, type: 'config_scan', startedAt });
    insertEvent({ id: `${id}-hook`, sessionId: id, type: 'hook', startedAt: startedAt + 1 });
  }

  it('excludeEmpty drops bookkeeping-only sessions and reports emptyCount', async () => {
    seedSessionA();
    insertGhost('G', NOW - HOUR_MS);

    const res = await activity().listSessions({ limit: 50, excludeEmpty: true });
    expect(res.items.map((s) => s.id)).toEqual(['A']);
    expect(res.emptyCount).toBe(1);
  });

  it('without the flag, zero-activity sessions stay listed but are still counted', async () => {
    seedSessionA();
    insertGhost('G', NOW - HOUR_MS);

    const res = await activity().listSessions({ limit: 50 });
    expect(res.items.map((s) => s.id)).toEqual(['A', 'G']);
    expect(res.emptyCount).toBe(1);
  });

  it('emptyCount respects the query filters, not the whole store', async () => {
    seedSessionA();
    insertGhost('G', NOW - HOUR_MS);
    insertGhost('H', NOW - 10 * DAY_MS);

    const res = await activity().listSessions({
      limit: 50,
      excludeEmpty: true,
      from: new Date(NOW - 2 * DAY_MS).toISOString(),
    });
    expect(res.emptyCount).toBe(1); // G only — H is outside the range
  });

  it('a session with real activity is never treated as empty', async () => {
    // One prompt is enough — only hook/config_scan children are bookkeeping.
    insertSession({ id: 'P', startedAt: NOW - HOUR_MS, attributes: {} });
    insertEvent({ id: 'P1', sessionId: 'P', type: 'prompt', startedAt: NOW - HOUR_MS + 1000 });

    const res = await activity().listSessions({ limit: 50, excludeEmpty: true });
    expect(res.items.map((s) => s.id)).toEqual(['P']);
    expect(res.emptyCount).toBe(0);
  });

  // A browser tab reports its own capture status on every load — even one
  // nobody typed a message in — so a session whose only child is that report
  // is exactly the ghost shape above, on a different event type. Positive
  // control at the end: adding a real prompt makes the same session listed,
  // which is what proves this case is not passing on a broken excludeEmpty
  // read.
  it('a session whose only child is a capture status is not listed as activity', async () => {
    insertSession({ id: 'W', startedAt: NOW - HOUR_MS, attributes: {} });
    insertEvent({ id: 'W1', sessionId: 'W', type: 'capture_status', startedAt: NOW - HOUR_MS + 1 });

    const empty = await activity().listSessions({ limit: 50, excludeEmpty: true });
    expect(empty.items.map((s) => s.id)).toEqual([]);
    expect(empty.emptyCount).toBe(1);

    insertEvent({ id: 'W2', sessionId: 'W', type: 'prompt', startedAt: NOW - HOUR_MS + 2 });
    const withPrompt = await activity().listSessions({ limit: 50, excludeEmpty: true });
    expect(withPrompt.items.map((s) => s.id)).toEqual(['W']);
  });
});

describe('getSession', () => {
  it('fetches only the rows the timeline renders — structural rows are filtered in SQL, not in JS', async () => {
    // A session's `llm_call`/`code_change`/`tool_use` rows outnumber the ones
    // the timeline shows, and reading them only to drop them in
    // `buildAuditEvent` costs the detail pane the whole session per open. The
    // timeline statement must return exactly the events the pane renders.
    seedSessionA();
    const recorded: RecordedQuery[] = [];
    const session = await new SqliteActivityRepository(
      recordingConnection(raw, recorded),
      () => NOW,
    ).getSession('A');
    const timeline = recorded.find((q) => q.sql.includes('AS target_id'));
    expect(timeline, 'getSession issued no timeline statement').toBeDefined();
    if (!timeline) throw new Error('unreachable: asserted above');
    const fetched = raw.prepare(timeline.sql).all(...(timeline.args as SQLInputValue[]));
    expect(fetched).toHaveLength(session?.events.length ?? -1);
  });

  it('marks a prompt whose body was expired, rather than titling it blank', async () => {
    // The timeline titles a prompt/response from `content`, so local body
    // expiry leaves it with nothing to show. A blank line reads as a bug; the
    // flag is what lets the view say the body is gone while the event, its
    // badges and its links all stay.
    seedSessionA();
    raw.exec(
      `UPDATE audit_events SET content = NULL, content_expired_at = 1
         WHERE root_session_id = 'A' AND event_type = 'prompt'`,
    );

    const session = await activity().getSession('A');
    const prompts = session?.events.filter((e) => e.kind === 'prompt') ?? [];
    expect(prompts.length, 'no prompt on the timeline to assert about').toBeGreaterThan(0);
    for (const p of prompts) {
      expect(p.title).toBe('');
      expect(p.bodyExpired).toBe(true);
    }
  });

  it('does not mark an event that never had a body', async () => {
    // The control. `bodyExpired` keys on the STAMP, so a row that simply never
    // carried a title must not claim something was taken from it.
    seedSessionA();
    const session = await activity().getSession('A');
    for (const e of session?.events ?? []) expect(e.bodyExpired).toBe(false);
  });

  it('assembles detail: tokens, tools, rollups, and drops structural rows', async () => {
    seedSessionA();
    const session = await activity().getSession('A');
    expect(session).not.toBeNull();
    if (!session) return;

    expect(session.host).toBe('globex-mbp.local');
    expect(session.cwd).toBe('~/code/payments-api');
    expect(session.models).toEqual(['claude-sonnet-4-6']);
    expect(session.turns).toBe(2);
    expect(session.findings).toBe(1);
    expect(session.shares).toBe(2);
    expect(session.commits).toBe(1);
    expect(session.tools).toEqual({ Read: 2, Bash: 1 });

    expect(session.tokens.inputTokens).toBe(1000);
    expect(session.tokens.outputTokens).toBe(200);
    expect(session.tokens.cacheCreation).toBe(50);
    expect(session.tokens.cacheRead).toBe(800);
    expect(session.tokens.totalTokens).toBe(2050);
    expect(session.tokens.model).toBe('claude-sonnet-4-6');
    expect(session.tokens.estimatedCostUsd).toBeNull();

    // The llm_call structural row is dropped; the session + others remain.
    const kinds = session.events.map((e) => e.kind);
    expect(kinds).not.toContain('llm_call');
    expect(kinds).toContain('session');
    expect(kinds).toContain('tool');
    expect(kinds).toContain('detection');
    expect(kinds).toContain('share');

    const detection = session.events.find((e) => e.kind === 'detection');
    expect(detection?.severity).toBe('critical');
    expect(detection?.link).toBe('detections');
    expect(detection?.targetId).toBe('fnd1');

    const internalShare = session.events.find((e) => e.id === 'A9');
    expect(internalShare?.internal).toBe(true);
  });

  it('shows a git_commit row and counts it with legacy commit rows', async () => {
    insertSession({ id: 'G', startedAt: NOW, attributes: { harness: 'claude-code' } });
    insertEvent({
      id: 'G1',
      sessionId: 'G',
      type: 'git_commit',
      startedAt: NOW + 1000,
      attributes: { commit: 'a'.repeat(40), kind: 'merge', attribution: 'command_window' },
    });
    insertEvent({ id: 'G2', sessionId: 'G', type: 'commit', startedAt: NOW + 2000, title: 'c1' });
    insertEvent({ id: 'G3', sessionId: 'G', type: 'git_commit', startedAt: NOW + 3000 });
    const session = await activity().getSession('G');
    expect(session?.commits).toBe(3);
    const commits = (session?.events ?? []).filter((e) => e.kind === 'commit');
    expect(commits).toContainEqual(
      expect.objectContaining({ id: 'G1', title: 'Commit aaaaaaaaa', detail: 'merge' }),
    );
    expect(commits).toContainEqual(expect.objectContaining({ id: 'G2', title: 'c1' }));
    expect(commits).toContainEqual(
      expect.objectContaining({ id: 'G3', title: 'Commit', detail: '' }),
    );
  });

  it('shows a model refusal', async () => {
    insertSession({ id: 'R', startedAt: NOW, attributes: { harness: 'claude-code' } });
    insertEvent({
      id: 'R1',
      sessionId: 'R',
      type: 'model_refusal',
      startedAt: NOW + 1000,
      attributes: { model: 'gpt-x', refusal_seam: 'request' },
    });
    insertEvent({ id: 'R2', sessionId: 'R', type: 'model_refusal', startedAt: NOW + 2000 });
    const session = await activity().getSession('R');
    const refusals = (session?.events ?? []).filter((e) => e.kind === 'refusal');
    expect(refusals).toEqual([
      expect.objectContaining({ id: 'R1', title: 'Model refused: gpt-x', detail: 'request' }),
      expect.objectContaining({ id: 'R2', title: 'Model refused', detail: '' }),
    ]);
  });

  it.each([
    ['numbers', 7],
    ['objects', { a: 1 }],
    ['arrays', ['a']],
    ['booleans', true],
  ])('renders commit and refusal rows whose attributes are %s', async (_, value) => {
    insertSession({ id: 'N', startedAt: NOW, attributes: { harness: 'claude-code' } });
    insertEvent({
      id: 'N1',
      sessionId: 'N',
      type: 'git_commit',
      startedAt: NOW + 1000,
      attributes: { commit: value, kind: value },
    });
    insertEvent({
      id: 'N2',
      sessionId: 'N',
      type: 'model_refusal',
      startedAt: NOW + 2000,
      attributes: { model: value, refusal_seam: value },
    });
    const session = await activity().getSession('N');
    expect(session?.events).toEqual([
      expect.anything(),
      expect.objectContaining({ id: 'N1', title: 'Commit', detail: '' }),
      expect.objectContaining({ id: 'N2', title: 'Model refused', detail: '' }),
    ]);
  });

  it('returns null for an unknown id', async () => {
    seedSessionA();
    expect(await activity().getSession('nope')).toBeNull();
  });
});

describe('tokenReports', () => {
  it('groups llm_call leaves per session with a read-time derived cost', async () => {
    seedSessionA();
    const reports = await activity().tokenReports();
    expect(reports).toHaveLength(1);
    const report = reports[0];
    expect(report?.sessionId).toBe('A');
    expect(report?.totalTokens).toBe(2050);
    expect(report?.rollups).toHaveLength(1);
    const roll = report?.rollups[0];
    expect(roll?.provider).toBe('anthropic');
    expect(roll?.model).toBe('claude-sonnet-4-6');
    // Priced by the reference Anthropic map → a positive estimate, not null.
    expect(report?.estimatedCostUsd).toBeGreaterThan(0);
    expect(report?.costIsPartial).toBe(false);
  });

  it('tokenReportForSession returns one breakdown, null for a token-less session', async () => {
    seedSessionA();
    // A session with no llm_call leaves (a tool-only session).
    insertSession({ id: 'T', startedAt: NOW - HOUR_MS, attributes: {} });
    insertEvent({
      id: 'T1',
      sessionId: 'T',
      type: 'tool_call',
      startedAt: NOW - HOUR_MS + 100,
      attributes: { tool: 'Read' },
    });

    const a = await activity().tokenReportForSession('A');
    expect(a?.sessionId).toBe('A');
    expect(a?.rollups).toHaveLength(1);

    expect(await activity().tokenReportForSession('T')).toBeNull();
  });

  it('flags a partial total when a leaf has unknown pricing', async () => {
    seedSessionA();
    // A non-Anthropic, non-local provider → cost null → the total is a lower bound.
    insertEvent({
      id: 'A-mystery',
      sessionId: 'A',
      type: 'llm_call',
      startedAt: NOW + 7000,
      attributes: { model: 'mystery-model', provider: 'mystery', input_tokens: 500 },
    });
    const report = (await activity().tokenReports())[0];
    expect(report?.rollups).toHaveLength(2);
    expect(report?.costIsPartial).toBe(true);
  });

  it('prices exactly what folding every call in JS would, tier and cache split included', async () => {
    // The repository groups calls in SQL and prices one synthetic leaf per
    // (session, provider, model, service_tier, band, billed columns) group.
    // That is exact only while the group key carries every dimension the cost
    // model does not sum over: drop the tier, the band or a billed column from
    // the key, or merge the 1h/5m cache-write split, and a session that mixed
    // them misprices. This holds the SQL fold to the
    // per-call fold across every shape a bag takes: both tiers, both cache
    // splits, web searches, an unknown provider, a bag with no provider or
    // model, missing token keys, and a NULL bag.
    const leaf = (id: string, session: string, at: number, a: Record<string, unknown>) => {
      insertEvent({ id, sessionId: session, type: 'llm_call', startedAt: at, attributes: a });
    };
    insertSession({ id: 'X', startedAt: NOW - HOUR_MS, attributes: {} });
    insertSession({ id: 'Y', startedAt: NOW - HOUR_MS, attributes: {} });
    const base = { model: 'claude-sonnet-4-6', provider: 'anthropic' };
    leaf('X1', 'X', NOW + 1, {
      ...base,
      input_tokens: 1000,
      output_tokens: 200,
      cache_creation_input_tokens: 300,
      cache_read_input_tokens: 4000,
      ephemeral_1h_input_tokens: 100,
      ephemeral_5m_input_tokens: 200,
      service_tier: 'standard',
      web_search_requests: 2,
    });
    leaf('X2', 'X', NOW + 2, {
      ...base,
      input_tokens: 500,
      output_tokens: 50,
      cache_creation_input_tokens: 60,
      ephemeral_5m_input_tokens: 60,
      service_tier: 'batch',
    });
    leaf('X3', 'X', NOW + 3, { ...base, input_tokens: 700, service_tier: 'batch' });
    leaf('X3s', 'X', NOW + 3, {
      ...base,
      input_tokens: 900,
      service_tier: 'batch',
      usage_channel: 'subscription',
    });
    leaf('X3k', 'X', NOW + 3, { ...base, input_tokens: 40, usage_channel: 'api_key' });
    leaf('X4', 'X', NOW + 4, {
      ...base,
      model: 'claude-opus-4-8',
      input_tokens: 10,
      output_tokens: 5,
    });
    leaf('X5', 'X', NOW + 5, { model: 'mystery-model', provider: 'mystery', input_tokens: 500 });
    leaf('X6', 'X', NOW + 6, { input_tokens: 5 });
    // GPT-5.4 bands at 272K on ONE request's whole prompt, cached tokens included.
    // Three mostly-cached 100K calls sum past the line while no call crosses it;
    // a 250K call crosses only the catalog's lower thresholds; a 300K call
    // crosses the line and prices at the band. A call carrying a cache write
    // has no OpenAI write rate, so the rollup is priced and partial at once.
    const gpt = { model: 'gpt-5.4', provider: 'openai' };
    for (const n of [7, 8, 9]) {
      leaf(`X${String(n)}`, 'X', NOW + n, {
        ...gpt,
        input_tokens: 2_000,
        cache_read_input_tokens: 98_000,
        output_tokens: 300,
      });
    }
    leaf('X10', 'X', NOW + 10, { ...gpt, input_tokens: 10_000, cache_read_input_tokens: 240_000 });
    leaf('X11', 'X', NOW + 11, { ...gpt, input_tokens: 15_000, cache_read_input_tokens: 285_000 });
    // A call carrying a cache write has no OpenAI write rate. It shares band 0
    // with the three priced calls above, and only it may lose its price.
    leaf('X14', 'X', NOW + 14, { ...gpt, input_tokens: 1_000, ephemeral_5m_input_tokens: 500 });
    // Haiku 5.5 bands at 100K, cache writes included. A write reported only as a
    // total, with no 1h/5m split, still counts toward the line: 60K + 50K
    // crosses it, 40K + 50K does not.
    const haiku = { model: 'claude-haiku-5-5', provider: 'anthropic' };
    leaf('X15', 'X', NOW + 15, {
      ...haiku,
      input_tokens: 60_000,
      cache_creation_input_tokens: 50_000,
    });
    leaf('X16', 'X', NOW + 16, {
      ...haiku,
      input_tokens: 40_000,
      cache_creation_input_tokens: 50_000,
    });
    // Each of these bills one column GPT-5.4 has no rate for, beside priced calls
    // that are otherwise alike in band 0: a web search, a 1h write and a 5m
    // write. Only the call itself may lose its price.
    leaf('X19', 'X', NOW + 19, {
      ...gpt,
      input_tokens: 2_000,
      cache_read_input_tokens: 98_000,
      output_tokens: 300,
      web_search_requests: 1,
    });
    leaf('X20', 'X', NOW + 20, {
      ...gpt,
      input_tokens: 1_500,
      cache_read_input_tokens: 98_000,
      output_tokens: 300,
      ephemeral_1h_input_tokens: 500,
    });
    leaf('X23', 'X', NOW + 23, {
      ...gpt,
      input_tokens: 1_500,
      cache_read_input_tokens: 98_000,
      output_tokens: 300,
      ephemeral_5m_input_tokens: 500,
    });
    // GPT-5.5 Pro publishes no cache-read rate: a call reading cache loses its
    // price, the calls beside it that read none keep theirs.
    const pro = { model: 'gpt-5.5-pro', provider: 'openai' };
    leaf('X24', 'X', NOW + 24, { ...pro, input_tokens: 1_000, output_tokens: 100 });
    leaf('X25', 'X', NOW + 25, { ...pro, input_tokens: 1_000, output_tokens: 100 });
    leaf('X26', 'X', NOW + 26, {
      ...pro,
      input_tokens: 1_000,
      output_tokens: 100,
      cache_read_input_tokens: 1_000,
    });
    // An unpriced 5m write alone in band 1.
    leaf('X21', 'X', NOW + 21, {
      ...gpt,
      input_tokens: 50_000,
      cache_read_input_tokens: 100_000,
      ephemeral_5m_input_tokens: 500,
    });
    // A bag whose write total exceeds its split prices both parts.
    leaf('X22', 'X', NOW + 22, {
      ...base,
      input_tokens: 10,
      cache_creation_input_tokens: 6_000,
      ephemeral_5m_input_tokens: 1_000,
    });
    // One bag reports its writes only as a total, one only as a split. Each
    // prices its own 5-minute write, so neither may cancel the other in a sum.
    leaf('X17', 'X', NOW + 17, { ...base, input_tokens: 10, cache_creation_input_tokens: 5_000 });
    leaf('X18', 'X', NOW + 18, { ...base, input_tokens: 10, ephemeral_5m_input_tokens: 5_000 });
    leaf('Y1', 'Y', NOW + 12, { ...base, input_tokens: 40, output_tokens: 4 });
    raw
      .prepare(
        `INSERT INTO audit_events (id, root_session_id, event_type, started_at, attributes)
         VALUES ('Y-null', 'Y', 'llm_call', ?, NULL)`,
      )
      .run(NOW + 13);

    // The per-call fold, straight off the bags, as the read used to do it.
    const bags = raw
      .prepare(
        `SELECT root_session_id AS sessionId, attributes FROM audit_events
          WHERE event_type = 'llm_call' AND attributes IS NOT NULL ORDER BY started_at`,
      )
      .all() as { sessionId: string; attributes: string }[];
    const expected = buildTokenReports(
      bags.map((b) => ({
        sessionId: b.sessionId,
        attributes: JSON.parse(b.attributes) as LlmCallAttributes,
      })),
      defaultCostModel,
    );

    const actual = await activity().tokenReports();
    expect(actual).toHaveLength(expected.length);
    for (const [i, report] of expected.entries()) {
      const got = actual[i];
      expect(got, `report ${String(i)}`).toBeDefined();
      if (!got) continue;
      const { estimatedCostUsd: expectedCost, rollups: expectedRollups, ...expectedRest } = report;
      const { estimatedCostUsd: gotCost, rollups: gotRollups, ...gotRest } = got;
      expect(gotRest).toEqual(expectedRest);
      // Priced per group rather than per call: equal up to float summation order.
      if (expectedCost === null) expect(gotCost).toBeNull();
      else expect(gotCost).toBeCloseTo(expectedCost, 9);
      const withoutCost = (roll: TokenRollup): Omit<TokenRollup, 'estimatedCostUsd'> => ({
        sessionId: roll.sessionId,
        model: roll.model,
        provider: roll.provider,
        inputTokens: roll.inputTokens,
        outputTokens: roll.outputTokens,
        cacheCreation: roll.cacheCreation,
        cacheRead: roll.cacheRead,
        totalTokens: roll.totalTokens,
        channel: roll.channel,
        costBasis: roll.costBasis,
      });
      expect(gotRollups.map(withoutCost)).toEqual(expectedRollups.map(withoutCost));
      for (const [j, roll] of expectedRollups.entries()) {
        const gotRoll = gotRollups[j];
        if (roll.estimatedCostUsd === null) expect(gotRoll?.estimatedCostUsd).toBeNull();
        else expect(gotRoll?.estimatedCostUsd).toBeCloseTo(roll.estimatedCostUsd, 9);
      }
    }
    // Not vacuous: the GPT-5.4 calls under the line are priced, so the equality
    // above compared a number, not two nulls.
    const gptRollup = actual
      .find((r) => r.sessionId === 'X')
      ?.rollups.find((r) => r.model === 'gpt-5.4');
    expect(gptRollup?.estimatedCostUsd).toBeGreaterThan(0);
    expect(actual.find((r) => r.sessionId === 'X')?.costIsPartial).toBe(true);
    // The priced GPT-5.4 calls keep their price beside the unpriced ones: three
    // band-0 calls at $0.034, the 250K call at the base rate ($0.085) and the
    // 300K call at the band ($0.2175).
    expect(gptRollup?.estimatedCostUsd).toBeCloseTo(3 * 0.034 + 0.085 + 0.2175, 9);
    // Two GPT-5.5 Pro calls at $30 / $180: 1,000 in and 100 out each.
    const proRollup = actual
      .find((r) => r.sessionId === 'X')
      ?.rollups.find((r) => r.model === 'gpt-5.5-pro');
    expect(proRollup?.estimatedCostUsd).toBeCloseTo((2 * (1_000 * 30 + 100 * 180)) / 1_000_000, 9);
    // The unsplit write crossing the 100K line bills at the band (60K x 0.50 +
    // 50K x 0.625); the one under it at the base (40K x 0.10 + 50K x 0.125).
    const haikuRollup = actual
      .find((r) => r.sessionId === 'X')
      ?.rollups.find((r) => r.model === 'claude-haiku-5-5');
    expect(haikuRollup?.estimatedCostUsd).toBeCloseTo(0.06125 + 0.01025, 9);
    // The same rows, one session at a time, agree with the cross-session read.
    for (const report of actual) {
      expect(await activity().tokenReportForSession(report.sessionId)).toEqual(report);
    }
  });

  it('prices calls on different UTC days apart and folds them into one rollup', async () => {
    insertSession({ id: 'D', startedAt: NOW - 2 * DAY_MS, attributes: {} });
    const bag = { provider: 'anthropic', model: 'claude-sonnet-4-6', input_tokens: 1_000_000 };
    insertEvent({
      id: 'D1',
      sessionId: 'D',
      type: 'llm_call',
      startedAt: NOW - DAY_MS,
      attributes: bag,
    });
    insertEvent({ id: 'D2', sessionId: 'D', type: 'llm_call', startedAt: NOW, attributes: bag });

    const report = await activity().tokenReportForSession('D');
    const roll = report?.rollups[0];
    expect(report?.rollups).toHaveLength(1);
    expect(roll?.inputTokens).toBe(2_000_000);
    expect(roll?.estimatedCostUsd).toBeCloseTo(6, 9);
  });

  it('windows leaves by fromMs', async () => {
    seedSessionA(); // its single llm_call leaf is stamped at NOW + 6000
    // A lower bound just after the leaf excludes it → no reports.
    expect(await activity().tokenReports(NOW + 6001)).toHaveLength(0);
    // A lower bound before the leaf includes it.
    expect(await activity().tokenReports(NOW)).toHaveLength(1);
  });
});

describe('harnessFacets', () => {
  it('returns only harnesses present, counting bare rows as claudecode', async () => {
    insertSession({ id: 'A', startedAt: NOW, attributes: { harness: 'claudecode' } });
    insertSession({ id: 'B', startedAt: NOW - HOUR_MS, attributes: { harness: 'cursor' } });
    insertSession({ id: 'Z', startedAt: NOW - 2 * HOUR_MS, attributes: {} }); // bare → claudecode
    const facets = await activity().harnessFacets();
    expect([...facets].sort()).toEqual(['claudecode', 'cursor']);
  });

  it('surfaces a claudeai root as claudeai, not the claudecode fail-open', async () => {
    insertSession({ id: 'W', startedAt: NOW, attributes: { harness: 'claudeai' } });
    expect(await activity().harnessFacets()).toEqual(['claudeai']);
  });

  it('a store of only bare roots surfaces exactly [claudecode]', async () => {
    insertSession({ id: 'X', startedAt: NOW, attributes: {} });
    insertSession({ id: 'Y', startedAt: NOW - HOUR_MS, attributes: {} });
    expect(await activity().harnessFacets()).toEqual(['claudecode']);
  });

  it('windows facets by fromMs', async () => {
    insertSession({ id: 'A', startedAt: NOW, attributes: { harness: 'claudecode' } });
    insertSession({ id: 'old', startedAt: NOW - 40 * DAY_MS, attributes: { harness: 'codex' } });
    // Only the recent (claudecode) session falls inside the 7-day window.
    expect(await activity().harnessFacets(NOW - 7 * DAY_MS)).toEqual(['claudecode']);
  });
});

describe('sessionActivity', () => {
  const MINUTE_MS = 60_000;

  it('spreads a session over 24 buckets that sum to its event count', async () => {
    insertSession({ id: 'A', startedAt: NOW });
    for (let i = 0; i < 48; i += 1) {
      insertEvent({
        id: `A${String(i)}`,
        sessionId: 'A',
        type: 'tool_call',
        startedAt: NOW + i * MINUTE_MS,
      });
    }
    const result = await activity().sessionActivity(['A']);
    const a = result.A;
    expect(a?.buckets).toHaveLength(ACTIVITY_SPARKLINE_BUCKETS);
    expect(a?.buckets.reduce((sum, n) => sum + n, 0)).toBe(48);
    expect(a?.buckets[0]).toBeGreaterThan(0);
    expect(a?.buckets[23]).toBeGreaterThan(0);
  });

  it('places the first event in the first bucket and the last in the last', async () => {
    insertSession({ id: 'A', startedAt: NOW });
    insertEvent({ id: 'A1', sessionId: 'A', type: 'prompt', startedAt: NOW });
    insertEvent({ id: 'A2', sessionId: 'A', type: 'tool_call', startedAt: NOW + 12 * MINUTE_MS });
    insertEvent({ id: 'A3', sessionId: 'A', type: 'response', startedAt: NOW + 24 * MINUTE_MS });
    const buckets = (await activity().sessionActivity(['A'])).A?.buckets;
    expect(buckets?.[0]).toBe(1);
    expect(buckets?.[12]).toBe(1);
    expect(buckets?.[23]).toBe(1);
  });

  it('puts a one-event session in the first bucket', async () => {
    insertSession({ id: 'A', startedAt: NOW });
    insertEvent({ id: 'A1', sessionId: 'A', type: 'prompt', startedAt: NOW });
    expect((await activity().sessionActivity(['A'])).A).toEqual({
      buckets: [1, ...Array<number>(ACTIVITY_SPARKLINE_BUCKETS - 1).fill(0)],
    });
  });

  it('puts a zero-length session in the first bucket', async () => {
    insertSession({ id: 'A', startedAt: NOW });
    for (const id of ['A1', 'A2', 'A3']) {
      insertEvent({ id, sessionId: 'A', type: 'tool_call', startedAt: NOW });
    }
    const buckets = (await activity().sessionActivity(['A'])).A?.buckets;
    expect(buckets).toEqual([3, ...Array<number>(23).fill(0)]);
  });

  it('keeps each session to its own events', async () => {
    insertSession({ id: 'A', startedAt: NOW });
    insertSession({ id: 'B', startedAt: NOW });
    insertEvent({ id: 'A1', sessionId: 'A', type: 'prompt', startedAt: NOW });
    insertEvent({ id: 'B1', sessionId: 'B', type: 'prompt', startedAt: NOW });
    insertEvent({ id: 'B2', sessionId: 'B', type: 'prompt', startedAt: NOW + MINUTE_MS });
    const result = await activity().sessionActivity(['A', 'B']);
    expect(result.A?.buckets.reduce((sum, n) => sum + n, 0)).toBe(1);
    expect(result.B?.buckets.reduce((sum, n) => sum + n, 0)).toBe(2);
  });

  it('leaves out an unknown id and a session with no events', async () => {
    insertSession({ id: 'A', startedAt: NOW });
    insertSession({ id: 'empty', startedAt: NOW });
    insertEvent({ id: 'A1', sessionId: 'A', type: 'prompt', startedAt: NOW });
    const result = await activity().sessionActivity(['A', 'missing', 'empty']);
    expect(Object.keys(result)).toEqual(['A']);
  });

  it('reads sessions whose ids name properties every object inherits', async () => {
    const ids = ['toString', 'constructor', '__proto__'];
    for (const [i, id] of ids.entries()) {
      insertSession({ id, startedAt: NOW });
      for (let n = 0; n <= i; n += 1) {
        insertEvent({
          id: `${id}-${String(n)}`,
          sessionId: id,
          type: 'prompt',
          startedAt: NOW + n,
        });
      }
    }
    const result = await activity().sessionActivity(ids);
    expect(Object.keys(result).sort()).toEqual([...ids].sort());
    for (const [i, id] of ids.entries()) {
      expect(Object.hasOwn(result, id)).toBe(true);
      const own = Object.getOwnPropertyDescriptor(result, id)?.value as
        { buckets: number[] } | undefined;
      expect(own?.buckets.reduce((sum, n) => sum + n, 0)).toBe(i + 1);
    }
    expect(Object.getPrototypeOf(result)).toBe(Object.prototype);
  });

  it('counts a repeated id once', async () => {
    insertSession({ id: 'A', startedAt: NOW });
    insertEvent({ id: 'A1', sessionId: 'A', type: 'prompt', startedAt: NOW });
    insertEvent({ id: 'A2', sessionId: 'A', type: 'prompt', startedAt: NOW + MINUTE_MS });
    const result = await activity().sessionActivity(['A', 'A', 'A']);
    expect(result.A?.buckets.reduce((sum, n) => sum + n, 0)).toBe(2);
    expect(result.A?.buckets).toHaveLength(ACTIVITY_SPARKLINE_BUCKETS);
  });

  it('binds each repeated id once', async () => {
    const recorded: RecordedQuery[] = [];
    const repo = new SqliteActivityRepository(recordingConnection(raw, recorded), () => NOW);
    await repo.sessionActivity(['A', 'B', 'A']);
    expect(recorded[0]?.args).toEqual([JSON.stringify(['A', 'B'])]);
  });

  it('takes 100 ids once repeats are counted once', async () => {
    const ids = Array.from({ length: 100 }, (_, i) => `s${String(i)}`);
    await expect(activity().sessionActivity([...ids, 's0'])).resolves.toEqual({});
  });

  it('reads nothing for no ids', async () => {
    const recorded: RecordedQuery[] = [];
    const repo = new SqliteActivityRepository(recordingConnection(raw, recorded), () => NOW);
    expect(await repo.sessionActivity([])).toEqual({});
    expect(recorded).toHaveLength(0);
  });

  it('refuses more than 100 ids', async () => {
    const ids = Array.from({ length: 101 }, (_, i) => `s${String(i)}`);
    await expect(activity().sessionActivity(ids)).rejects.toThrow(RangeError);
  });

  it('reads a page of sessions in one statement', async () => {
    insertSession({ id: 'A', startedAt: NOW });
    insertSession({ id: 'B', startedAt: NOW });
    insertEvent({ id: 'A1', sessionId: 'A', type: 'prompt', startedAt: NOW });
    insertEvent({ id: 'B1', sessionId: 'B', type: 'prompt', startedAt: NOW });
    const recorded: RecordedQuery[] = [];
    const repo = new SqliteActivityRepository(recordingConnection(raw, recorded), () => NOW);
    await repo.sessionActivity(['A', 'B']);
    expect(recorded).toHaveLength(1);
  });
});

// The live OSS capture path writes bare-ish session roots (no title/models,
// tool calls under `tool_name` not `tool`, no `prompt` events) — these verify the
// read side reconstructs the display fields from the real leaf data anyway.
describe('read-side reconstruction from real (non-fixture) capture shape', () => {
  it('groups tool calls by the canonical tool_name attribute', async () => {
    insertSession({ id: 'R', startedAt: NOW, attributes: { harness: 'claudecode' } });
    insertEvent({
      id: 'R-t1',
      sessionId: 'R',
      type: 'tool_call',
      startedAt: NOW + 1,
      attributes: { tool_name: 'Bash', tool_use_id: 'tu1' },
    });
    insertEvent({
      id: 'R-t2',
      sessionId: 'R',
      type: 'tool_call',
      startedAt: NOW + 2,
      attributes: { tool_name: 'Bash', tool_use_id: 'tu2' },
    });
    insertEvent({
      id: 'R-t3',
      sessionId: 'R',
      type: 'tool_call',
      startedAt: NOW + 3,
      attributes: { tool_name: 'Read', tool_use_id: 'tu3' },
    });

    const session = await activity().getSession('R');
    expect(session?.tools).toEqual({ Bash: 2, Read: 1 });
  });

  it('derives turns from distinct llm_call run_key (no prompt events) and models from the leaves', async () => {
    insertSession({ id: 'R', startedAt: NOW, attributes: { harness: 'claudecode' } });
    // Two turns (run_key p1, p2), first turn used two models.
    const leaf = (id: string, at: number, a: Record<string, unknown>) => {
      insertEvent({ id, sessionId: 'R', type: 'llm_call', startedAt: at, attributes: a });
    };
    leaf('R-l1', NOW + 1, {
      model: 'claude-opus-4-8',
      provider: 'anthropic',
      input_tokens: 10,
      run_key: 'p1',
    });
    leaf('R-l2', NOW + 2, {
      model: 'claude-haiku-4-5',
      provider: 'anthropic',
      input_tokens: 5,
      run_key: 'p1',
    });
    leaf('R-l3', NOW + 3, {
      model: 'claude-opus-4-8',
      provider: 'anthropic',
      input_tokens: 20,
      run_key: 'p2',
    });

    const session = await activity().getSession('R');
    expect(session?.turns).toBe(2); // distinct run_keys p1, p2
    expect(session?.models).toEqual(['claude-haiku-4-5', 'claude-opus-4-8']); // distinct, sorted
  });

  it('falls back the title to project, then repo, then a session-id stub when no content', async () => {
    // Empty content (title='') + a project attribute → project is the title.
    insertSession({
      id: 'proj-sess',
      startedAt: NOW,
      title: '',
      attributes: { project: 'payments-api' },
    });
    // Empty content + no project/repo → a short session-id stub.
    insertSession({ id: 'abcdef0123456789', startedAt: NOW - HOUR_MS, title: '', attributes: {} });

    const list = await activity().listSessions({ limit: 50 });
    const byId = new Map(list.items.map((s) => [s.id, s.title]));
    expect(byId.get('proj-sess')).toBe('payments-api');
    expect(byId.get('abcdef0123456789')).toBe('Session abcdef01');
  });
});

describe('activity fixtures + legacy sample purge', () => {
  it('reads the rich fixture sessions, then purgeSampleData removes exactly them', async () => {
    seedSampleFixtures(raw);

    // The repo bound to the facade's connection uses the wall clock — the fixture
    // timestamps are now-relative, so every session is inside the default window.
    const seeded = await db.activity.listSessions({ limit: 50 });
    expect(seeded.items.length).toBe(7);
    expect(seeded.items.every((s) => s.id.startsWith('sample:activity:'))).toBe(true);

    const detail = await db.activity.getSession('sample:activity:payments-idempotency');
    expect(detail?.status).toBe('active');
    expect(detail?.findings).toBe(1);
    expect(detail?.shares).toBe(2);
    expect(detail?.tokens.inputTokens).toBe(128_400);
    expect(detail?.events.some((e) => e.kind === 'session')).toBe(true);

    seedSessionA(); // a real (non-sample) session alongside the legacy rows
    db.purgeSampleData();
    expect(hasSampleActivityRows()).toBe(false);
    const remaining = await db.activity.listSessions({ limit: 50 });
    expect(remaining.items.length).toBe(1);
  });

  it('is a no-op on a store with only real session rows', () => {
    seedSessionA();
    purgeSampleData(raw);
    expect(hasSampleActivityRows()).toBe(false);
    const count = (raw.prepare('SELECT count(*) AS n FROM audit_events').get() as { n: number }).n;
    expect(count).toBeGreaterThan(0);
  });
});

function hasSampleActivityRows(): boolean {
  const row = raw
    .prepare("SELECT count(*) AS n FROM audit_events WHERE id LIKE 'sample:activity:%'")
    .get() as { n: number };
  return row.n > 0;
}
