'use client';
import type { ActivitySession, SessionTokenReport } from '@akasecurity/schema';
import {
  Button,
  cn,
  Popover,
  PopoverContent,
  PopoverTrigger,
  SegmentedControl,
  SegmentedControlItem,
} from '@akasecurity/ui-kit';
import {
  Fragment,
  type ReactNode,
  useCallback,
  useEffect,
  useId,
  useState,
  useSyncExternalStore,
} from 'react';

import { formatNumber } from '../lib/numberFormat.ts';
import { ArrowDownIcon, ArrowUpIcon, CheckIcon, ChevronDownIcon } from '../shared/icons.tsx';
import { Provider, PROVIDERS } from '../shared/Provider.tsx';
import { SessionStatusBadge, ToolChip } from './atoms.tsx';
import type { BuildActivityLinkHref } from './AuditTimelineView.tsx';
import { CoworkGrantsSummary } from './CoworkGrantsSummary.tsx';
import {
  cacheHitPct,
  dayLabel,
  durationLabel,
  formatCostTotal,
  startLabel,
  tokenLabel,
} from './format.ts';
import { HARNESS_KIND, toolEntries, toolTotal } from './meta.ts';
import {
  CostByModel,
  Footer,
  type LiveFindings,
  LiveFindingsLink,
  MetaGrid,
  RECORD,
  RecordedEvents,
  SessionActions,
  TokenBand,
  triggeredTitle,
} from './session-meta.tsx';
import {
  SessionTranscriptView,
  type SessionTranscriptViewProps,
} from './transcript/SessionTranscriptView.tsx';
import {
  ACTIVITY_VIEW_MODES,
  type ActivityViewMode,
  isActivityViewMode,
  subscribeNothing,
  useActivityDetailsOpen,
  useActivitySummaryOpen,
  useActivityViewMode,
  useActivityViewModeSettled,
} from './view-mode.ts';

export type SessionTranscript = Omit<
  SessionTranscriptViewProps,
  'harness' | 'locale' | 'linkHref' | 'summary' | 'onSummaryClose' | 'stripSlot'
>;

const VIEW_LABEL: Record<ActivityViewMode, string> = {
  transcript: 'Transcript',
  audit: 'Audit log',
  raw: 'Raw',
};

const TOP_TOOLS = 3;

/** The narrowest transcript area that holds the summary as a column beside it. */
const SUMMARY_COLUMN_MIN = 1180;

/**
 * Whether the element given to the returned ref is at least `min` px wide, kept
 * current as it resizes. Null until there is an element to measure. The width is
 * read once on attach and then from the observer's entries, never during render,
 * where reading it would force a layout of the transcript on every update.
 */
function useWideEnough(
  min: number,
): [(el: HTMLElement | null) => (() => void) | undefined, boolean | null] {
  const [wide, setWide] = useState<boolean | null>(null);
  const measure = useCallback(
    (element: HTMLElement | null) => {
      if (element === null) return undefined;
      setWide(element.clientWidth >= min);
      const observer =
        typeof ResizeObserver === 'undefined'
          ? undefined
          : new ResizeObserver((entries) => {
              const entry = entries.at(-1);
              if (entry) setWide(entry.contentRect.width >= min);
            });
      observer?.observe(element);
      return () => {
        observer?.disconnect();
        setWide(null);
      };
    },
    [min],
  );
  return [measure, wide];
}

/** The first 8 and last 7 characters of a long id. */
function shortId(id: string): string {
  return id.length > 16 ? `${id.slice(0, 8)}…${id.slice(-7)}` : id;
}

function clipboardOf(): Clipboard | undefined {
  return (navigator as Partial<Navigator>).clipboard;
}

const ID = 'min-w-12 shrink-[2] font-mono text-xs text-text-3';

const COPIED_FOR_MS = 2000;

function SessionId({ id }: { id: string }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return undefined;
    const timer = setTimeout(() => {
      setCopied(false);
    }, COPIED_FOR_MS);
    return () => {
      clearTimeout(timer);
    };
  }, [copied]);
  const canCopy = useSyncExternalStore(
    subscribeNothing,
    () => clipboardOf() !== undefined,
    () => false,
  );
  if (!canCopy) {
    return (
      <span title={id} className={cn(ID, 'truncate')}>
        {shortId(id)}
      </span>
    );
  }
  return (
    <>
      <button
        type="button"
        title={id}
        aria-label={`Copy session id ${id}`}
        onClick={() => {
          void clipboardOf()
            ?.writeText(id)
            .then(
              () => {
                setCopied(true);
              },
              () => undefined,
            );
        }}
        onBlur={() => {
          setCopied(false);
        }}
        className={cn(
          ID,
          'inline-flex cursor-pointer items-center gap-1 rounded-sm hover:text-text focus-visible:outline-2 focus-visible:outline-primary',
        )}
      >
        <span className="truncate">{shortId(id)}</span>
        {copied && <CheckIcon aria-hidden focusable={false} className="size-3 text-ok-ink" />}
      </button>
      <span role="status" className="sr-only">
        {copied ? 'Session id copied' : ''}
      </span>
    </>
  );
}

function Chip({ value }: { value: string }) {
  return (
    <span
      title={value}
      className="max-w-64 truncate rounded-md border border-border bg-surface-2 px-1.5 font-mono text-xs text-text-2"
    >
      {value}
    </span>
  );
}

function Divider() {
  return <span aria-hidden className="h-3.5 w-px bg-border" />;
}

function Count({ value, locale, unit }: { value: number; locale: string; unit: string }) {
  return (
    <span className="whitespace-nowrap">
      <b className="font-medium tabular-nums text-text">{formatNumber(value, locale)}</b> {unit}
    </span>
  );
}

function Findings({
  findings,
  liveFindings,
  locale,
}: {
  findings: number;
  liveFindings: LiveFindings;
  locale: string;
}) {
  if (findings === 0 && !liveFindings) return <span className="text-ok-ink">No findings</span>;
  return (
    <span className="inline-flex items-center gap-x-1.5 whitespace-nowrap">
      {findings > 0 && (
        <span className="font-semibold text-sev-critical-ink" title={triggeredTitle(findings)}>
          {formatNumber(findings, locale)} triggered
        </span>
      )}
      {findings > 0 && liveFindings && <span className="text-text-3">·</span>}
      {liveFindings && (
        <LiveFindingsLink
          liveFindings={liveFindings}
          label={formatNumber(liveFindings.count, locale)}
        />
      )}
    </span>
  );
}

function Tools({
  session,
  toolHref,
  locale,
}: {
  session: ActivitySession;
  toolHref?: ((toolName: string) => string) | undefined;
  locale: string;
}) {
  const tools = toolEntries(session.tools);
  const rest = tools.length - TOP_TOOLS;
  return (
    <span className="inline-flex min-w-0 flex-wrap items-center gap-x-1.5">
      <span className="whitespace-nowrap">
        <b className="font-medium tabular-nums text-text">
          {formatNumber(toolTotal(session.tools), locale)}
        </b>{' '}
        {toolTotal(session.tools) === 1 ? 'tool call' : 'tool calls'}
        {tools.length > 0 && ':'}
      </span>
      {tools.slice(0, TOP_TOOLS).map((t, index) => {
        const label = `${t.name} ${formatNumber(t.n, locale)}`;
        return (
          <Fragment key={t.name}>
            {index > 0 && <span aria-hidden>·</span>}
            {toolHref ? (
              <a
                href={toolHref(t.name)}
                title={`Findings captured via ${t.name}`}
                className="whitespace-nowrap text-text-2 underline-offset-2 hover:underline"
              >
                {label}
              </a>
            ) : (
              <span className="whitespace-nowrap text-text-2">{label}</span>
            )}
          </Fragment>
        );
      })}
      {rest > 0 && (
        <Popover>
          <PopoverTrigger asChild>
            <Button variant="link" tone="primary" className="h-auto p-0 text-xs font-medium">
              +{formatNumber(rest, locale)} more<span className="sr-only"> tools</span>
            </Button>
          </PopoverTrigger>
          <PopoverContent align="end" className="max-w-md p-2.5">
            <div
              role="list"
              aria-label="Tool calls"
              className="flex flex-wrap items-center gap-1.5"
            >
              {tools.map((t) => (
                <span key={t.name} role="listitem">
                  <ToolChip
                    name={t.name}
                    n={t.n}
                    locale={locale}
                    {...(toolHref ? { href: toolHref(t.name) } : {})}
                  />
                </span>
              ))}
            </div>
          </PopoverContent>
        </Popover>
      )}
    </span>
  );
}

function MetaLine({
  session,
  tokenReport,
  liveFindings,
  toolHref,
  renderedAt,
  locale,
}: {
  session: ActivitySession;
  tokenReport: SessionTokenReport | null;
  liveFindings: LiveFindings;
  toolHref?: ((toolName: string) => string) | undefined;
  renderedAt: number;
  locale: string;
}) {
  const { tokens } = session;
  return (
    <div className="mt-1.5 flex flex-wrap items-center gap-x-3.5 gap-y-1 text-xs text-text-3">
      {session.branches.map((branch) => (
        <Chip key={`branch ${branch}`} value={branch} />
      ))}
      {session.models.map((model) => (
        <Chip key={`model ${model}`} value={model} />
      ))}
      <span className="whitespace-nowrap">
        {startLabel(session.startedAt, locale)} {dayLabel(session.startedAt, new Date(renderedAt))}{' '}
        ·{' '}
        <b className="font-medium text-text">
          {durationLabel(session.startedAt, session.endedAt, session.status, renderedAt)}
        </b>
      </span>
      <Count value={session.turns} locale={locale} unit={session.turns === 1 ? 'turn' : 'turns'} />
      <Findings findings={session.findings} liveFindings={liveFindings} locale={locale} />
      <span className="whitespace-nowrap">
        egress{' '}
        <b className="font-medium text-text">
          {session.shares > 0
            ? `${formatNumber(session.shares, locale)} ${session.shares === 1 ? 'destination' : 'destinations'}`
            : 'none'}
        </b>
      </span>
      <Divider />
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
        <span className="inline-flex items-center" title="Input tokens">
          <ArrowUpIcon aria-hidden focusable={false} className="size-3" />
          <b className="font-medium tabular-nums text-text">{tokenLabel(tokens.inputTokens)}</b>
          <span className="sr-only"> in</span>
        </span>
        <span className="inline-flex items-center" title="Output tokens">
          <ArrowDownIcon aria-hidden focusable={false} className="size-3" />
          <b className="font-medium tabular-nums text-text">{tokenLabel(tokens.outputTokens)}</b>
          <span className="sr-only"> out</span>
        </span>
        <span>
          ·{' '}
          <b className="font-medium tabular-nums text-text">
            {formatNumber(cacheHitPct(tokens), locale)}%
          </b>{' '}
          cache
        </span>
        {tokenReport && (
          <span title="Estimated cost">
            ·{' '}
            <b className="font-medium tabular-nums text-text">
              {formatCostTotal(tokenReport.estimatedCostUsd ?? 0, tokenReport.costIsPartial)}
            </b>
          </span>
        )}
      </span>
      <Divider />
      <Tools session={session} toolHref={toolHref} locale={locale} />
    </div>
  );
}

function Toolbar({ children }: { children: ReactNode }) {
  return (
    <div className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1 border-b border-border px-4 py-1.5">
      {children}
    </div>
  );
}

function ToggleButton({
  open,
  controls,
  onToggle,
  children,
}: {
  open: boolean;
  controls: string | undefined;
  onToggle: () => void;
  children: ReactNode;
}) {
  return (
    <Button
      variant="outline"
      size="sm"
      className="h-7 shrink-0 gap-1"
      aria-expanded={open}
      aria-controls={controls}
      onClick={onToggle}
    >
      {children}
      <ChevronDownIcon
        aria-hidden
        focusable={false}
        className={cn('size-3.5', open && 'rotate-180')}
      />
    </Button>
  );
}

/** A session with its transcript: a two-line header, one toolbar row and the chosen view. */
export function CompactSessionDetail({
  session,
  tokenReport,
  liveFindings,
  linkHref,
  toolHref,
  onExpand,
  overlayClose = false,
  transcript,
  inspector,
  renderedAt,
  locale,
}: {
  session: ActivitySession;
  tokenReport: SessionTokenReport | null;
  liveFindings: LiveFindings;
  linkHref?: BuildActivityLinkHref;
  toolHref?: (toolName: string) => string;
  onExpand?: () => void;
  overlayClose?: boolean;
  transcript: SessionTranscript;
  inspector: boolean;
  renderedAt: number;
  locale: string;
}) {
  const harness = PROVIDERS[session.harness];
  const source = `${harness.label} · ${HARNESS_KIND[session.harness]}`;
  const [detailsOpen, setDetailsOpen] = useActivityDetailsOpen();
  const [storedSummary, setStoredSummary] = useActivitySummaryOpen(inspector);
  const [panelOpen, setPanelOpen] = useState(false);
  const [measure, wide] = useWideEnough(SUMMARY_COLUMN_MIN);
  const panelFor = `${session.id} ${String(wide === true)}`;
  const [shownPanelFor, setShownPanelFor] = useState(panelFor);
  if (shownPanelFor !== panelFor) {
    setShownPanelFor(panelFor);
    setPanelOpen(false);
  }
  const summaryOpen = wide === true ? storedSummary : panelOpen;
  const [mode, setMode] = useActivityViewMode();
  const settled = useActivityViewModeSettled();
  const [stripSlot, setStripSlot] = useState<HTMLDivElement | null>(null);
  const detailsId = useId();
  const summaryId = useId();
  const record = { session, locale, ...(linkHref ? { linkHref } : {}) };

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className={cn('shrink-0 border-b border-border px-4 py-2', overlayClose && 'pr-14')}>
        <div className="flex min-w-0 items-center gap-2.5">
          <span title={source} className="shrink-0">
            <Provider id={session.harness} size={26} />
            <span className="sr-only">{source}</span>
          </span>
          <span
            className="min-w-16 shrink truncate font-display text-base font-semibold text-text"
            title={session.title}
          >
            {session.title}
          </span>
          <span className="shrink-0">
            <SessionStatusBadge status={session.status} />
          </span>
          <SessionId key={session.id} id={session.id} />
          <span className="flex-1" />
          <ToggleButton
            open={detailsOpen}
            controls={detailsId}
            onToggle={() => {
              setDetailsOpen(!detailsOpen);
            }}
          >
            Details
          </ToggleButton>
          <SessionActions session={session} onExpand={onExpand} />
        </div>
        <MetaLine
          session={session}
          tokenReport={tokenReport}
          liveFindings={liveFindings}
          toolHref={toolHref}
          renderedAt={renderedAt}
          locale={locale}
        />
      </div>
      <div id={detailsId} hidden={!detailsOpen} className="shrink-0">
        {detailsOpen && (
          <>
            <div className="border-b border-border px-5 py-3">
              <MetaGrid
                session={session}
                liveFindings={liveFindings}
                renderedAt={renderedAt}
                locale={locale}
                className="mt-0"
              />
            </div>
            {session.coworkGrants && (
              <CoworkGrantsSummary grants={session.coworkGrants} locale={locale} />
            )}
            <TokenBand
              session={session}
              tokenReport={tokenReport}
              toolHref={toolHref}
              locale={locale}
            />
            <CostByModel tokenReport={tokenReport} />
          </>
        )}
      </div>
      <Toolbar>
        <SegmentedControl
          aria-label="Session view"
          value={mode}
          onValueChange={(next: string) => {
            if (isActivityViewMode(next)) setMode(next);
          }}
        >
          {ACTIVITY_VIEW_MODES.map((value) => (
            <SegmentedControlItem key={value} value={value}>
              {VIEW_LABEL[value]}
            </SegmentedControlItem>
          ))}
        </SegmentedControl>
        {mode === 'transcript' ? (
          <>
            <div ref={setStripSlot} className="flex h-7 min-w-48 flex-1 items-center" />
            <ToggleButton
              open={summaryOpen}
              controls={summaryOpen ? summaryId : undefined}
              onToggle={() => {
                if (wide === true) setStoredSummary(!summaryOpen);
                else setPanelOpen(!summaryOpen);
              }}
            >
              Summary
            </ToggleButton>
          </>
        ) : (
          <span className="ml-auto font-mono text-xs text-text-3">
            {formatNumber(session.events.length, locale)}{' '}
            {session.events.length === 1 ? 'event' : 'events'}
          </span>
        )}
      </Toolbar>
      {mode === 'transcript' ? (
        <div ref={measure} className="min-h-0 flex-1">
          <SessionTranscriptView
            key={session.id}
            {...transcript}
            onShown={settled ? transcript.onShown : undefined}
            harness={session.harness}
            locale={locale}
            summary={summaryOpen ? (wide === true ? 'beside' : 'above') : undefined}
            summaryId={summaryId}
            onSummaryClose={() => {
              setPanelOpen(false);
            }}
            stripSlot={stripSlot}
            {...(linkHref ? { linkHref } : {})}
          />
        </div>
      ) : (
        <>
          <div className={RECORD}>
            <RecordedEvents raw={mode === 'raw'} {...record} />
          </div>
          <Footer harness={session.harness} />
        </>
      )}
    </div>
  );
}
