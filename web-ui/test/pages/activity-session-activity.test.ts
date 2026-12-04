import type { ActivitySessionSparkline, ActivitySessionSummary } from '@akasecurity/schema';
import { ACTIVITY_SPARKLINE_BUCKETS, ACTIVITY_SPARKLINE_MAX_SESSIONS } from '@akasecurity/schema';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const sessionActivity =
  vi.fn<(ids: readonly string[]) => Promise<Record<string, ActivitySessionSparkline>>>();

function summary(id: string, findings: number): ActivitySessionSummary {
  return {
    id,
    harness: 'claudecode',
    title: id,
    project: 'api',
    repo: 'acme/api',
    branches: ['main'],
    startedAt: '2026-07-05T08:00:00.000Z',
    endedAt: null,
    status: 'active',
    turns: 1,
    findings,
    shares: 0,
  };
}

let listed: ActivitySessionSummary[] = [];

const fakeStore = {
  activity: {
    stats: () =>
      Promise.resolve({
        sessionsToday: 0,
        liveNow: 0,
        toolCallsToday: 0,
        findingsToday: 0,
        egressToday: 0,
      }),
    listSessions: () => Promise.resolve({ items: listed, nextCursor: null, emptyCount: 0 }),
    tokenReports: () => Promise.resolve([]),
    harnessFacets: () => Promise.resolve([]),
    getSession: () => Promise.resolve(null),
    tokenReportForSession: () => Promise.resolve(null),
    sessionActivity,
  },
  findings: { sessionFindingsCount: () => Promise.resolve(0) },
};

vi.mock('../../app/lib/db.ts', () => ({ db: () => fakeStore }));

const { default: ActivityPage } = await import('../../app/(app)/activity/page.tsx');

/** Every value of the prop named `key` anywhere in the element tree. */
function collectProp(node: unknown, key: string, into: unknown[] = []): unknown[] {
  if (Array.isArray(node)) {
    for (const child of node) collectProp(child, key, into);
    return into;
  }
  if (node === null || typeof node !== 'object') return into;
  const props: unknown = (node as { props?: unknown }).props;
  if (props === null || typeof props !== 'object') return into;
  const bag = props as Record<string, unknown>;
  if (key in bag) into.push(bag[key]);
  for (const value of Object.values(bag)) collectProp(value, key, into);
  return into;
}

const render = () => ActivityPage({ searchParams: Promise.resolve({}) });

const drawn: ActivitySessionSparkline = {
  buckets: Array<number>(ACTIVITY_SPARKLINE_BUCKETS).fill(1),
};

describe('the activity page reads each listed session activity once', () => {
  beforeEach(() => {
    sessionActivity.mockReset();
    listed = [summary('quiet', 0), summary('flagged', 2)];
  });

  it('asks for no more sessions than the read takes', async () => {
    listed = Array.from({ length: ACTIVITY_SPARKLINE_MAX_SESSIONS + 5 }, (_, i) =>
      summary(`s${String(i)}`, 0),
    );
    sessionActivity.mockResolvedValue({});
    await render();
    const [ids] = sessionActivity.mock.calls[0] ?? [[]];
    expect(ids).toEqual(listed.slice(0, ACTIVITY_SPARKLINE_MAX_SESSIONS).map((s) => s.id));
  });

  it('asks for the listed sessions in one read', async () => {
    sessionActivity.mockResolvedValue({ quiet: drawn });
    const tree = await render();
    expect(sessionActivity).toHaveBeenCalledTimes(1);
    expect(sessionActivity.mock.calls).toEqual([[['quiet', 'flagged']]]);
    expect(collectProp(tree, 'sessionActivity')).toEqual([{ quiet: drawn }]);
  });

  it('still renders the list when the read throws before it returns a promise', async () => {
    sessionActivity.mockImplementation(() => {
      throw new Error('store busy');
    });
    const tree = await render();
    expect(collectProp(tree, 'sessionActivity')).toEqual([undefined]);
    const sessions = collectProp(tree, 'sessions')[0] as ActivitySessionSummary[];
    expect(sessions.map((s) => s.id)).toEqual(['quiet', 'flagged']);
  });

  it('still renders the list when the read fails, without sparklines', async () => {
    sessionActivity.mockRejectedValue(new Error('store busy'));
    const tree = await render();
    expect(collectProp(tree, 'sessionActivity')).toEqual([undefined]);
    const sessions = collectProp(tree, 'sessions')[0] as ActivitySessionSummary[];
    expect(sessions.map((s) => s.id)).toEqual(['quiet', 'flagged']);
  });
});
