import {
  ActivityTokenUsageView,
  formatNumber,
  rangeLabel,
  rangeToFromIso,
} from '@akasecurity/dashboard-ui';
import {
  ACTIVITY_SPARKLINE_MAX_SESSIONS,
  type ActivitySessionSparkline,
  aggregateTokenUsage,
} from '@akasecurity/schema';
import { cn } from '@akasecurity/ui-kit';

import { RangeSelect } from '../../components/RangeSelect';
import { db } from '../../lib/db';
import { renderLocale } from '../../lib/render-locale';
import { renderInstant } from '../../lib/rendered-at';
import { ActivityClient } from './ActivityClient';
import {
  type ActivitySearchParams,
  parseActivityRange,
  parseExpanded,
  parseHarness,
  parseQuery,
  parseSelectedId,
  parseShowEmpty,
  toListQuery,
} from './filters';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export const metadata = { title: 'Activity' };

const SUBTITLE = 'Your local harness sessions, reconstructed from the audit log';

// The sparkline is decoration: a read that throws or rejects draws the list
// without it.
async function readSparklines(
  read: () => Promise<Record<string, ActivitySessionSparkline>>,
): Promise<Record<string, ActivitySessionSparkline> | undefined> {
  try {
    return await read();
  } catch {
    return undefined;
  }
}

// Reads the local store's reconstructed harness sessions — today stats + the
// filtered session list — for the URL's search/harness/range, resolves the
// selected session detail, then hands off to the client shell for the interactive
// master/detail. List state lives in the URL so this re-runs server-side on every
// change. Renders through the shared dashboard-ui views, reading local
// persistence directly — the store is server-only.
export default async function ActivityPage({
  searchParams,
}: {
  searchParams: Promise<ActivitySearchParams>;
}) {
  const sp = await searchParams;
  const q = parseQuery(sp);
  const harness = parseHarness(sp);
  const range = parseActivityRange(sp);
  const requestedId = parseSelectedId(sp);
  const showEmpty = parseShowEmpty(sp);
  const expanded = parseExpanded(sp);

  const activity = db().activity;

  // Captured before the range bound below so the query window and every
  // rendered label this request produces come from the SAME instant, rather
  // than a range bound computed a clock read apart from the labels it scopes.
  const renderedAt = renderInstant();
  // And the one locale every count and time below is formatted in.
  const locale = await renderLocale();

  // The time-range lower bound the session list uses, reused to scope the token
  // panel and the harness filter to the window on screen (range maps to `now − N
  // days`; rows/leaves/harnesses before it are excluded).
  const rangeFromMs = Date.parse(rangeToFromIso(range, renderedAt));

  const [stats, list, tokenReports, harnessOptions] = await Promise.all([
    activity.stats(),
    activity.listSessions(toListQuery(q, harness, range, showEmpty, renderedAt)),
    activity.tokenReports(rangeFromMs),
    // Only the harnesses that actually have sessions in this range populate the
    // filter (not the full enum).
    activity.harnessFacets(rangeFromMs),
  ]);
  const tokenUsage = aggregateTokenUsage(tokenReports);
  const label = rangeLabel(range);

  // Honor the pinned ?id whenever one is present — a deep link (e.g. the
  // findings drawer's "View session") must show THAT session even when the
  // current search/range excludes it from the list; an unknown id renders the
  // detail pane's empty state rather than silently swapping in another session.
  // With no ?id, default to the first row so the pane isn't empty needlessly.
  const selectedId = requestedId || (list.items[0]?.id ?? '');
  const [sessionActivity, [detail, sessionTokenReport]] = await Promise.all([
    readSparklines(() =>
      activity.sessionActivity(
        list.items.slice(0, ACTIVITY_SPARKLINE_MAX_SESSIONS).map((session) => session.id),
      ),
    ),
    selectedId
      ? Promise.all([activity.getSession(selectedId), activity.tokenReportForSession(selectedId)])
      : Promise.resolve([null, null] as const),
  ]);

  // The session → findings drilldown. Two numbers coexist: `detail.findings`
  // tallies transcript firings (every re-detection counts), while /findings
  // lists the live-enforced store's unique values — so the link carries its
  // destination's own count and appears only when that page has rows to show.
  const liveCount = detail ? await db().findings.sessionFindingsCount(detail.id) : 0;
  const liveFindings =
    detail && liveCount > 0
      ? { count: liveCount, href: `/findings?session=${encodeURIComponent(detail.id)}` }
      : null;

  const today = [
    {
      key: 'sessions',
      value: stats.sessionsToday,
      one: 'session active today',
      many: 'sessions active today',
      live: false,
    },
    { key: 'live', value: stats.liveNow, one: 'live now', many: 'live now', live: true },
    {
      key: 'tools',
      value: stats.toolCallsToday,
      one: 'tool call',
      many: 'tool calls',
      live: false,
    },
    {
      key: 'findings',
      value: stats.findingsToday,
      one: 'finding triggered',
      many: 'findings triggered',
      live: false,
    },
    {
      key: 'egress',
      value: stats.egressToday,
      one: 'egress event',
      many: 'egress events',
      live: false,
    },
  ].map(({ value, one, many, ...rest }) => ({ ...rest, value, label: value === 1 ? one : many }));
  return (
    <div className="flex min-h-full flex-col p-6 min-[820px]:h-full min-[820px]:min-h-0">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 pb-3">
        <h1
          className="font-display text-xl font-semibold text-text"
          title={SUBTITLE}
          aria-description={SUBTITLE}
        >
          Activity
        </h1>
        <ul
          aria-label="Today"
          className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1 text-sm text-text-3"
        >
          {today.map(({ key, value, label, live }) => (
            <li key={key} className="whitespace-nowrap">
              <b className={cn('font-semibold tabular-nums', live ? 'text-ok-ink' : 'text-text')}>
                {formatNumber(value, locale)}
              </b>{' '}
              {label}
            </li>
          ))}
        </ul>
        <div className="ml-auto flex shrink-0 items-center gap-2">
          <ActivityTokenUsageView
            summary={tokenUsage}
            isLoading={false}
            error={null}
            rangeLabel={label}
          />
          <RangeSelect value={range} />
        </div>
      </div>

      <ActivityClient
        sessions={list.items}
        sessionActivity={sessionActivity}
        detail={detail}
        tokenReport={sessionTokenReport}
        liveFindings={liveFindings}
        q={q}
        harness={harness}
        harnessOptions={harnessOptions}
        range={range}
        selectedId={selectedId}
        hasMore={Boolean(list.nextCursor)}
        emptyCount={list.emptyCount}
        showEmpty={showEmpty}
        expanded={expanded}
        renderedAt={renderedAt}
        locale={locale}
      />
    </div>
  );
}
