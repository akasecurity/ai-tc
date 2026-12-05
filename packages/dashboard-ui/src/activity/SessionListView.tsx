'use client';
// Left pane: search + harness filter, then sessions grouped by day. Props-driven —
// the app owns the filter state and passes a flat, most-recent-first session list
// (the @akasecurity/schema `ActivitySessionSummary[]`); this view groups by day
// (viewer-local) and derives the row's time/duration labels. Renders its own
// loading / error / empty states so both apps share one behaviour.
import type {
  ActivitySessionSparkline,
  ActivitySessionSummary,
  Harness,
} from '@akasecurity/schema';
import { Button, cn, Skeleton } from '@akasecurity/ui-kit';

import { formatDateTime } from '../lib/dateFormat.ts';
import { formatNumber } from '../lib/numberFormat.ts';
import { relativeTime } from '../lib/relativeTime.ts';
import { BranchIcon, ClockIcon, ListIcon, RepoIcon, ShieldCheckIcon } from '../shared/icons.tsx';
import { Provider } from '../shared/Provider.tsx';
import { SearchField } from '../shared/SearchField.tsx';
import { WidgetError } from '../shared/widget-state.tsx';
import { Metric, StatusDot } from './atoms.tsx';
import { durationLabel, groupSessionsByDay } from './format.ts';
import { HarnessSelect } from './HarnessSelect.tsx';

/** The full start instant in a row's tooltip: the fields `toLocaleString()` prints. */
const STARTED_AT_TITLE: Intl.DateTimeFormatOptions = {
  year: 'numeric',
  month: 'numeric',
  day: 'numeric',
  hour: 'numeric',
  minute: '2-digit',
  second: '2-digit',
};

const MIN_BAR_PCT = 8;

function barHeight(count: number, peak: number): string {
  if (peak <= 0 || count <= 0) return '0%';
  return `${String(Math.max(MIN_BAR_PCT, Math.round((count / peak) * 100)))}%`;
}

function Sparkline({ activity }: { activity: ActivitySessionSparkline }) {
  const peak = Math.max(...activity.buckets);
  return (
    <span
      aria-hidden="true"
      data-slot="session-sparkline"
      className="ml-auto flex h-3.5 w-18 shrink-0 items-end gap-px"
    >
      {activity.buckets.map((count, i) => (
        <span
          key={i}
          data-slot="session-sparkline-bar"
          className="flex-1 rounded-[1px] bg-text-3"
          style={{ height: barHeight(count, peak) }}
        />
      ))}
    </span>
  );
}

function SessionRow({
  session,
  selected,
  onSelect,
  renderedAt,
  locale,
  activity,
}: {
  session: ActivitySessionSummary;
  activity: ActivitySessionSparkline | undefined;
  selected: boolean;
  onSelect: () => void;
  renderedAt: number;
  locale: string;
}) {
  const flagged = session.findings > 0;
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-current={selected ? 'true' : undefined}
      className={cn(
        'relative cursor-pointer block w-full rounded-lg px-3 py-2.5 text-left transition-colors',
        selected ? 'bg-primary-tint' : 'hover:bg-surface-2',
      )}
    >
      <div className="mb-2 flex items-center gap-2.5">
        <Provider id={session.harness} size={26} />
        <div className="min-w-0 flex-1">
          <div className="truncate text-ui font-semibold text-text" title={session.title}>
            {session.title}
          </div>
        </div>
        <StatusDot status={session.status} />
      </div>
      <div className="mb-2 flex items-center gap-1.5 font-mono text-label text-text-3">
        <RepoIcon aria-hidden focusable={false} className="size-3 shrink-0" />
        <span className="min-w-0 max-w-[50%] truncate" title={session.project}>
          {session.project}
        </span>
        <span className="shrink-0 text-text-3">·</span>
        <BranchIcon aria-hidden focusable={false} className="size-3 shrink-0" />
        <span className="min-w-0 flex-1 truncate" title={session.branches[0]}>
          {session.branches[0]}
        </span>
      </div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        {/* The label reads `renderedAt` and the `title` reads `locale`, so both
            halves of this element match across server and client. */}
        <span
          className="text-xs font-semibold text-text-2"
          title={formatDateTime(Date.parse(session.startedAt), locale, STARTED_AT_TITLE)}
        >
          {relativeTime(session.startedAt, renderedAt)}
        </span>
        <Metric icon={ClockIcon}>
          {durationLabel(session.startedAt, session.endedAt, session.status, renderedAt)}
        </Metric>
        <Metric icon={ListIcon}>
          {formatNumber(session.turns, locale)} {session.turns === 1 ? 'turn' : 'turns'}
        </Metric>
        {flagged && (
          <span className="inline-flex items-center gap-1 whitespace-nowrap text-xs font-semibold text-sev-critical-ink">
            <ShieldCheckIcon aria-hidden focusable={false} className="size-3" />
            {session.findings}
          </span>
        )}
        {activity && <Sparkline activity={activity} />}
      </div>
    </button>
  );
}

/** A session in two lines: what it is, then where and how long. */
function CompactSessionRow({
  session,
  selected,
  onSelect,
  renderedAt,
  locale,
  activity,
}: {
  session: ActivitySessionSummary;
  activity: ActivitySessionSparkline | undefined;
  selected: boolean;
  onSelect: () => void;
  renderedAt: number;
  locale: string;
}) {
  const [branch] = session.branches;
  const project =
    session.project !== '' && session.project !== session.title ? session.project : null;
  const name = project === null ? session.title : `${session.title} · ${project}`;
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-current={selected ? 'true' : undefined}
      className={cn(
        'grid w-full cursor-pointer grid-cols-[22px_minmax(0,1fr)_auto] items-center gap-x-2.5 gap-y-0.5 rounded-lg px-2.5 py-1.5 text-left transition-colors',
        selected ? 'bg-primary-tint' : 'hover:bg-surface-2',
      )}
    >
      <span className="row-span-2">
        <Provider id={session.harness} size={22} />
      </span>
      <span className="flex min-w-0 items-center gap-1.5">
        <span className="truncate text-ui font-semibold text-text" title={name}>
          {session.title}
          {project !== null && <span className="sr-only">, {project}</span>}
        </span>
        <StatusDot status={session.status} />
      </span>
      {activity ? <Sparkline activity={activity} /> : <span />}
      <span className="col-span-2 flex min-w-0 items-center gap-2 whitespace-nowrap text-xs text-text-3">
        {branch !== undefined && (
          <span className="min-w-0 truncate font-mono" title={branch}>
            {branch}
          </span>
        )}
        <span
          className="shrink-0"
          title={formatDateTime(Date.parse(session.startedAt), locale, STARTED_AT_TITLE)}
        >
          {relativeTime(session.startedAt, renderedAt)}
        </span>
        <span className="shrink-0">
          · {durationLabel(session.startedAt, session.endedAt, session.status, renderedAt)} ·{' '}
          {formatNumber(session.turns, locale)} {session.turns === 1 ? 'turn' : 'turns'}
        </span>
        {session.findings > 0 && (
          <span className="shrink-0 font-semibold text-sev-critical-ink">
            {formatNumber(session.findings, locale)}{' '}
            {session.findings === 1 ? 'finding' : 'findings'}
          </span>
        )}
      </span>
    </button>
  );
}

function SkeletonRow() {
  return (
    <div className="rounded-lg px-3 py-2.5">
      <div className="mb-2 flex items-center gap-2.5">
        <Skeleton className="size-6.5 shrink-0 rounded-lg" />
        <Skeleton className="h-4 flex-1" />
      </div>
      <Skeleton className="mb-2 h-3 w-2/3" />
      <Skeleton className="h-3 w-1/2" />
    </div>
  );
}

export function SessionListView({
  sessions,
  selectedId,
  onSelect,
  query,
  onQuery,
  searchMaxLength,
  harness,
  harnessOptions,
  onHarness,
  isLoading,
  error,
  hasMore = false,
  emptyCount = 0,
  showEmpty = false,
  onToggleEmpty,
  renderedAt,
  locale,
  activity,
  density = 'comfortable',
}: {
  sessions: ActivitySessionSummary[];
  selectedId: string;
  onSelect: (id: string) => void;
  query: string;
  onQuery: (q: string) => void;
  /** The longest search term the host's server accepts; omitted leaves the box
   * uncapped (the local store has no such limit). A typing aid, not a limit:
   * the host still cuts what it sends — see SearchField's `maxLength`. */
  searchMaxLength?: number;
  harness: Harness[];
  /** Harnesses to offer in the filter — omitted shows the full enum. */
  harnessOptions?: Harness[];
  onHarness: (next: Harness[]) => void;
  isLoading: boolean;
  error: string | null;
  hasMore?: boolean;
  /** Zero-activity ("background") sessions in range — the collapse toggle's
   * label. 0 hides the toggle entirely. */
  emptyCount?: number;
  /** Whether zero-activity sessions are currently listed. */
  showEmpty?: boolean;
  /** Flips showEmpty; omitted hides the toggle. */
  onToggleEmpty?: () => void;
  /**
   * The instant this render is measured against, in epoch milliseconds. The host
   * captures one and every relative label below reads it. Required: a view that
   * picks its own instant renders one string while the server renders it and
   * another when the browser hydrates it. See ../lib/relativeTime.ts.
   */
  renderedAt: number;
  /**
   * The locale the rows' times are formatted in: the one the host resolved for
   * this request. Required for the reason `renderedAt` is. See ../lib/locale.ts.
   */
  locale: string;
  /** Each listed session's activity over its lifetime, by session id. A session
   * absent from it draws no sparkline. */
  activity?: Record<string, ActivitySessionSparkline>;
  /** `compact` draws each session in two lines and the search and filter in one row. */
  density?: 'comfortable' | 'compact';
}) {
  const compact = density === 'compact';
  const Row = compact ? CompactSessionRow : SessionRow;
  const days = groupSessionsByDay(sessions, new Date(renderedAt));
  const harnessSelect = (
    <HarnessSelect
      value={harness}
      onChange={onHarness}
      {...(harnessOptions ? { options: harnessOptions } : {})}
      {...(compact ? { compact } : {})}
    />
  );
  const filtersActive = query.trim() !== '' || harness.length > 0;

  const noun = emptyCount === 1 ? 'background session' : 'background sessions';
  const emptyToggle =
    emptyCount > 0 && onToggleEmpty ? (
      <div className="px-2 py-2 text-center">
        <Button
          variant="link"
          tone="primary"
          className="text-label font-normal"
          onClick={onToggleEmpty}
        >
          {showEmpty
            ? `Hide ${String(emptyCount)} ${noun}`
            : `${String(emptyCount)} ${noun} hidden — show`}
        </Button>
      </div>
    ) : null;

  return (
    <div className="flex h-full min-h-0 flex-col">
      {/* A column with a gap rather than a margin on the field, so the limit hint
          SearchField renders at the cap is spaced like the controls around it. */}
      <div
        className={
          compact
            ? 'flex shrink-0 items-start gap-2 border-b border-border p-2.5 [&>*:first-child]:min-w-0 [&>*:first-child]:flex-1'
            : 'flex shrink-0 flex-col gap-2 border-b border-border p-3'
        }
      >
        <SearchField
          value={query}
          onValueChange={onQuery}
          label="Search sessions and events"
          placeholder="Search sessions & events…"
          surface="card"
          className="h-8.5 px-2.5"
          iconClassName="size-3.5"
          {...(searchMaxLength === undefined ? {} : { maxLength: searchMaxLength })}
        />
        {compact ? <div className="w-32 shrink-0">{harnessSelect}</div> : harnessSelect}
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto p-2" aria-busy={isLoading}>
        {error ? (
          <div className="p-2">
            <WidgetError message={error} />
          </div>
        ) : isLoading && sessions.length === 0 ? (
          <div className="flex flex-col gap-1">
            <SkeletonRow />
            <SkeletonRow />
            <SkeletonRow />
          </div>
        ) : days.length === 0 ? (
          <div className="py-10 text-center text-sm text-text-3">
            {filtersActive
              ? 'No sessions match'
              : emptyCount > 0
                ? 'No active sessions in this range'
                : 'No sessions recorded yet'}
            {emptyToggle}
          </div>
        ) : (
          <>
            {days.map((group) => (
              <div key={group.day} className="mb-1.5">
                <div className="flex items-center gap-2 px-2 pb-1.5 pt-2">
                  <span className="text-label font-semibold uppercase tracking-wider text-text-3">
                    {group.day}
                  </span>
                  <span className="h-px flex-1 bg-hairline" />
                  <span className="text-label text-text-3">{group.items.length}</span>
                </div>
                <div className="flex flex-col gap-1">
                  {group.items.map((session) => (
                    <Row
                      key={session.id}
                      session={session}
                      activity={
                        activity && Object.hasOwn(activity, session.id)
                          ? activity[session.id]
                          : undefined
                      }
                      renderedAt={renderedAt}
                      locale={locale}
                      selected={session.id === selectedId}
                      onSelect={() => {
                        onSelect(session.id);
                      }}
                    />
                  ))}
                </div>
              </div>
            ))}
            {emptyToggle}
            {hasMore && (
              <div className="px-2 py-3 text-center text-label text-text-3">
                Showing the most recent {sessions.length} sessions — narrow the range to see more.
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
