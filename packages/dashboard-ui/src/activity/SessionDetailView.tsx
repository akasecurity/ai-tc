'use client';
// Right pane: full detail for one session — header + meta grid, token/tool band,
// the audit timeline, and a source footer. Presentational (takes the session via
// props) and renders its own loading / error / empty states, so both apps share
// one behaviour. Token figures + time labels are derived from the semantic
// @akasecurity/schema `ActivitySession` (raw counts + ISO timestamps).
import type { ActivitySession, SessionTokenReport } from '@akasecurity/schema';
import { Button, cn, SegmentedControl, SegmentedControlItem, Skeleton } from '@akasecurity/ui-kit';
import { type ReactNode, useState } from 'react';

import { MetaItem } from '../shared/DetailFields.tsx';
import {
  ArrowDownIcon,
  ArrowUpIcon,
  ArrowUpRightIcon,
  BoltIcon,
  DownloadIcon,
  ExpandIcon,
  ListIcon,
  TerminalIcon,
} from '../shared/icons.tsx';
import { Provider, PROVIDERS } from '../shared/Provider.tsx';
import { WidgetEmpty, WidgetError } from '../shared/widget-state.tsx';
import { MetaChips, SessionStatusBadge, ToolChip } from './atoms.tsx';
import { AuditTimelineView, type BuildActivityLinkHref } from './AuditTimelineView.tsx';
import {
  cacheHitPct,
  dayLabel,
  durationLabel,
  formatCostTotal,
  formatUsd,
  startLabel,
  tokenLabel,
} from './format.ts';
import { HARNESS_KIND, toolEntries, toolTotal } from './meta.ts';
import {
  SessionTranscriptView,
  type SessionTranscriptViewProps,
} from './transcript/SessionTranscriptView.tsx';
import {
  ACTIVITY_VIEW_MODES,
  type ActivityViewMode,
  isActivityViewMode,
  useActivityViewMode,
  useActivityViewModeSettled,
} from './view-mode.ts';

type SessionTranscript = Omit<SessionTranscriptViewProps, 'harness' | 'locale' | 'linkHref'>;

const VIEW_LABEL: Record<ActivityViewMode, string> = {
  transcript: 'Transcript',
  audit: 'Audit log',
  raw: 'Raw',
};

// Export the reconstructed session (meta + token report + full timeline) as a
// pretty-printed JSON file — the "Download" action. Client-only (Blob + a
// transient anchor); a no-op if the DOM APIs are unavailable (SSR safety).
function downloadSession(session: ActivitySession): void {
  if (typeof document === 'undefined' || typeof URL.createObjectURL !== 'function') return;
  const blob = new Blob([JSON.stringify(session, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = `session-${session.id.slice(0, 12)}.json`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

/**
 * A single-line meta value: truncated to its column with the whole string on
 * hover (and exposed to assistive tech through the same `title`).
 *
 * Meta values here are unbounded — a working dir, a branch name, a session id —
 * and letting one wrap costs the pane several rows of height that the audit
 * timeline below would otherwise get. `text` is the hover/tooltip string, which
 * is the full value even when `children` renders it decorated.
 */
function MetaLine({ text, mono = false }: { text: string; mono?: boolean }) {
  return (
    <span className={cn('block truncate', mono && 'font-mono')} title={text}>
      {text}
    </span>
  );
}

interface RecordProps {
  session: ActivitySession;
  locale: string;
  linkHref?: BuildActivityLinkHref;
}

const RECORD = 'min-h-0 flex-1 overflow-y-auto px-5 py-4.5';

function RecordedEvents({ raw, session, locale, linkHref }: RecordProps & { raw: boolean }) {
  if (!raw) {
    return (
      <AuditTimelineView
        events={session.events}
        locale={locale}
        {...(linkHref ? { linkHref } : {})}
      />
    );
  }
  if (session.events.length === 0) {
    return <WidgetEmpty message="No events recorded for this session yet" />;
  }
  return (
    <pre className="overflow-x-auto rounded-lg border border-border bg-surface-2 p-3 text-label leading-relaxed text-text-2">
      {JSON.stringify(session.events, null, 2)}
    </pre>
  );
}

function Footer({ children }: { children?: ReactNode }) {
  return (
    <div className="flex shrink-0 items-center gap-2 border-t border-border px-5 py-2.5 text-xs text-text-3">
      <TerminalIcon aria-hidden focusable={false} className="size-3.5" />
      <span className="font-mono">Source: ~/.claude/audit.log</span>
      {children}
    </div>
  );
}

/** The audit timeline, or the raw event JSON when toggled. */
function AuditRecord(props: RecordProps) {
  const [rawOpen, setRawOpen] = useState(false);
  return (
    <>
      <div className={RECORD}>
        <div className="mb-4 flex items-center gap-2 text-label font-semibold uppercase tracking-wider text-text-3">
          {rawOpen ? 'Raw events' : 'Audit log'}
          <span className="text-text-3">·</span>
          <span className="font-mono text-label font-medium normal-case tracking-normal text-text-3">
            {props.session.events.length} events
          </span>
        </div>
        <RecordedEvents raw={rawOpen} {...props} />
      </div>
      <Footer>
        <Button
          variant="link"
          tone="primary"
          className="ml-auto text-ui"
          onClick={() => {
            setRawOpen((v) => !v);
          }}
        >
          <ListIcon aria-hidden focusable={false} className="size-3.5" />
          {rawOpen ? 'View timeline' : 'View raw events'}
        </Button>
      </Footer>
    </>
  );
}

/** The transcript, the audit timeline or the raw event JSON, as the switch says. */
function SwitchedRecord({
  transcript,
  summaryBeside,
  ...props
}: RecordProps & { transcript: SessionTranscript; summaryBeside: boolean }) {
  const { session, locale, linkHref } = props;
  const [mode, setMode] = useActivityViewMode();
  const settled = useActivityViewModeSettled();
  return (
    <>
      <div className="flex shrink-0 border-b border-border px-5 py-2.5">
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
      </div>
      {mode === 'transcript' ? (
        <div className="min-h-0 flex-1">
          <SessionTranscriptView
            key={session.id}
            {...transcript}
            onShown={settled ? transcript.onShown : undefined}
            harness={session.harness}
            locale={locale}
            summary={summaryBeside ? 'beside' : 'collapsed'}
            {...(linkHref ? { linkHref } : {})}
          />
        </div>
      ) : (
        <>
          <div className={RECORD}>
            <RecordedEvents raw={mode === 'raw'} {...props} />
          </div>
          <Footer />
        </>
      )}
    </>
  );
}

function DetailBody({
  session,
  tokenReport,
  liveFindings,
  linkHref,
  toolHref,
  onExpand,
  overlayClose = false,
  transcript,
  summaryBeside = false,
  renderedAt,
  locale,
}: {
  session: ActivitySession;
  tokenReport?: SessionTokenReport | null;
  liveFindings?: { count: number; href: string } | null;
  linkHref?: BuildActivityLinkHref;
  toolHref?: (toolName: string) => string;
  onExpand?: () => void;
  overlayClose?: boolean;
  transcript?: SessionTranscript;
  summaryBeside?: boolean;
  /**
   * The instant this render is measured against, in epoch milliseconds. The host
   * captures one and every relative label below reads it. Required: a view that
   * picks its own instant renders one string while the server renders it and
   * another when the browser hydrates it. See ../lib/relativeTime.ts.
   */
  renderedAt: number;
  /**
   * The locale numbers and times below are formatted in: the one the host
   * resolved for this request. Required for the reason `renderedAt` is — a view
   * that falls back to the renderer's own locale renders one string on the
   * server and another in the browser. See ../lib/locale.ts.
   */
  locale: string;
}) {
  const harness = PROVIDERS[session.harness];
  const tools = toolEntries(session.tools);

  return (
    <div className="flex h-full min-h-0 flex-col">
      {/* Header + meta grid. In a slide-over the host paints its own close
          control over the top-right corner, so the action row yields that space
          rather than sitting under it. */}
      <div className={cn('shrink-0 border-b border-border px-5 py-4', overlayClose && 'pr-14')}>
        <div className="flex items-start gap-3.5">
          <Provider id={session.harness} size={40} />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2.5">
              <span
                className="min-w-0 truncate font-display text-lg font-semibold text-text"
                title={session.title}
              >
                {session.title}
              </span>
              <SessionStatusBadge status={session.status} />
            </div>
            <div className="mt-1 flex items-center gap-2 text-ui text-text-3">
              <span className="shrink-0 whitespace-nowrap">
                {harness.label} · {HARNESS_KIND[session.harness]}
              </span>
              <span className="shrink-0 text-text-3">·</span>
              <span className="min-w-0 truncate font-mono" title={session.id}>
                {session.id}
              </span>
            </div>
          </div>
          <div className="flex shrink-0 gap-1">
            {onExpand && (
              <Button
                variant="ghost"
                size="sm"
                title="Open this session in the full-width inspector"
                aria-label="Open this session in the full-width inspector"
                onClick={onExpand}
              >
                <ExpandIcon aria-hidden focusable={false} className="size-4" />
              </Button>
            )}
            <Button
              variant="ghost"
              size="sm"
              title="Export session data as JSON"
              aria-label="Export session data as JSON"
              onClick={() => {
                downloadSession(session);
              }}
            >
              <DownloadIcon aria-hidden focusable={false} className="size-4" />
            </Button>
          </div>
        </div>
        {/* Every cell is one line high and truncates — the full value is on hover.
            A wrapped working dir or branch used to cost the pane rows of height
            that the timeline below needs, and `min-w-0` on the cells is what
            lets a grid column shrink below its content at all. */}
        <div className="mt-3.5 grid 2xl:grid-cols-4 grid-cols-3 gap-x-4 gap-y-3 [&>*]:min-w-0">
          <MetaItem label="Working dir">
            <MetaLine text={session.cwd} mono />
          </MetaItem>
          <MetaItem label="Branch">
            <MetaChips items={session.branches} mono nowrap />
          </MetaItem>
          <MetaItem label="Model">
            <MetaChips items={session.models} mono nowrap />
          </MetaItem>
          <MetaItem label="Started">
            <MetaLine
              text={`${startLabel(session.startedAt, locale)} · ${dayLabel(session.startedAt, new Date(renderedAt))}`}
            />
          </MetaItem>
          <MetaItem label="Duration">
            <MetaLine
              text={durationLabel(session.startedAt, session.endedAt, session.status, renderedAt)}
            />
          </MetaItem>
          <MetaItem label="Turns">{session.turns}</MetaItem>
          {/* In the Findings cell the tally is what yields when the column is
              narrow — the "enforced live" link is the actionable half and stays
              whole. */}
          <MetaItem label="Findings">
            {session.findings > 0 || liveFindings ? (
              <span className="flex items-center gap-x-1.5 overflow-hidden whitespace-nowrap">
                {session.findings > 0 && (
                  <span
                    className="min-w-0 shrink truncate font-semibold text-sev-critical-ink"
                    title={`${String(session.findings)} triggered — detection firings across this session's transcript; the same value fires once per event it appears in`}
                  >
                    {session.findings} triggered
                  </span>
                )}
                {session.findings > 0 && liveFindings && (
                  <span className="shrink-0 text-text-3">·</span>
                )}
                {liveFindings && (
                  <a
                    href={liveFindings.href}
                    className="inline-flex shrink-0 items-center gap-0.5 font-semibold text-sev-critical-ink underline-offset-2 hover:underline"
                    title="Unique findings recorded by live enforcement — open in Findings"
                  >
                    {liveFindings.count} enforced live
                    <ArrowUpRightIcon aria-hidden focusable={false} className="size-3.5" />
                  </a>
                )}
              </span>
            ) : (
              <span className="text-ok-ink">None</span>
            )}
          </MetaItem>
          <MetaItem label="Egress">
            {session.shares > 0 ? `${String(session.shares)} destinations` : 'None'}
          </MetaItem>
        </div>
      </div>

      {/* Token + tool band */}
      <div className="flex shrink-0 flex-wrap items-center gap-5 border-b border-border bg-surface-2 px-5 py-3">
        <div className="flex items-center gap-3.5">
          <span className="inline-flex items-center gap-1.5 text-ui">
            <ArrowUpIcon aria-hidden focusable={false} className="size-3.5 text-text-3" />
            <b className="font-semibold tabular-nums">{tokenLabel(session.tokens.inputTokens)}</b>
            <span className="text-text-3">in</span>
          </span>
          <span className="inline-flex items-center gap-1.5 text-ui">
            <ArrowDownIcon aria-hidden focusable={false} className="size-3.5 text-text-3" />
            <b className="font-semibold tabular-nums">{tokenLabel(session.tokens.outputTokens)}</b>
            <span className="text-text-3">out</span>
          </span>
          <span className="inline-flex items-center gap-1.5 text-ui">
            <BoltIcon aria-hidden focusable={false} className="size-3.5 text-primary" />
            <b className="font-semibold tabular-nums text-primary">
              {cacheHitPct(session.tokens)}%
            </b>
            <span className="text-text-3">cache</span>
          </span>
          {/* Estimated cost — DERIVED at read time from the token report (token
              counts are exact truth; cost is `~$X`, or `≥ $X` when some calls
              had unknown pricing). Absent (no report passed) → hidden. */}
          {tokenReport && (
            <span className="inline-flex items-center gap-1.5 text-ui">
              <b className="font-semibold tabular-nums text-text">
                {formatCostTotal(tokenReport.estimatedCostUsd ?? 0, tokenReport.costIsPartial)}
              </b>
              <span className="text-text-3">est. cost</span>
            </span>
          )}
        </div>
        <span className="h-5 w-px bg-border" />
        <div className="flex flex-1 flex-wrap items-center gap-2 max-h-22 overflow-y-auto">
          <span className="text-xs font-semibold text-text-3">
            {toolTotal(session.tools)} tool calls
          </span>
          {tools.map((t) => (
            <ToolChip
              key={t.name}
              name={t.name}
              n={t.n}
              locale={locale}
              {...(toolHref ? { href: toolHref(t.name) } : {})}
            />
          ))}
        </div>
      </div>

      {/* Per-model token/cost breakdown — only when the session touched more than
          one (provider, model); a single-model session is fully covered by the
          band above. Each chip: model · total tokens · estimated cost. */}
      {tokenReport && tokenReport.rollups.length > 1 && (
        <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border bg-surface-2 px-5 py-2.5">
          <span className="text-label font-semibold uppercase tracking-wider text-text-3">
            Cost by model
          </span>
          {tokenReport.rollups.map((r) => (
            <span
              key={`${r.provider} ${r.model}`}
              className="inline-flex items-center gap-1.5 rounded-full border border-border bg-surface py-0.5 px-2 text-xs text-text-2"
            >
              <span className="font-mono text-text">{r.model}</span>
              <span className="tabular-nums text-text-3">{tokenLabel(r.totalTokens)}</span>
              <span className="tabular-nums text-text">
                {r.estimatedCostUsd !== null ? formatUsd(r.estimatedCostUsd) : '—'}
              </span>
            </span>
          ))}
        </div>
      )}

      {transcript ? (
        <SwitchedRecord
          session={session}
          transcript={transcript}
          summaryBeside={summaryBeside}
          locale={locale}
          {...(linkHref ? { linkHref } : {})}
        />
      ) : (
        <AuditRecord session={session} locale={locale} {...(linkHref ? { linkHref } : {})} />
      )}
    </div>
  );
}

export function SessionDetailView({
  session,
  isLoading,
  error,
  tokenReport,
  liveFindings,
  linkHref,
  toolHref,
  onExpand,
  overlayClose,
  transcript,
  summaryBeside,
  renderedAt,
  locale,
}: {
  session: ActivitySession | null;
  isLoading: boolean;
  error: string | null;
  /** The selected session's per-(provider, model) token report + derived cost.
   * Optional: some hosts pass it (from @akasecurity/persistence); a host
   * that omits it (e.g. until cost is available) leaves the
   * band/breakdown hidden. */
  tokenReport?: SessionTokenReport | null;
  /** The session's live-enforced findings: unique-value count + the
   * session-scoped findings-page href it links to. Shown beside the
   * transcript-firing tally (`session.findings`), which counts every firing —
   * the two legitimately differ. Optional/null → only the tally renders. */
  liveFindings?: { count: number; href: string } | null;
  /** Href builder for the timeline's cross-referencing event links — see
   * BuildActivityLinkHref. Omitted → the timeline renders no deep links. */
  linkHref?: BuildActivityLinkHref;
  /** Href for a tool chip (e.g. the findings page filtered to that tool).
   * Optional: omitted, the chips render as plain text. */
  toolHref?: (toolName: string) => string;
  /** Opens this session in the host's full-width inspector. Omitted (and in the
   * inspector itself, which is already expanded) hides the expand control. */
  onExpand?: () => void;
  /** The host paints a close control over this view's top-right corner (a
   * slide-over does) — reserve room for it in the header's action row. */
  overlayClose?: boolean;
  /** The session's recorded turns. Given, the view opens on them and offers a
   * switch between the transcript, the audit log and the raw events. */
  transcript?: SessionTranscript;
  /** Shows the transcript's session summary as a column beside it from 1180 px
   * wide, and as a closed disclosure below that. Otherwise the summary is a
   * closed disclosure at every width. */
  summaryBeside?: boolean;
  /**
   * The instant this render is measured against, in epoch milliseconds. The host
   * captures one and every relative label below reads it. Required: a view that
   * picks its own instant renders one string while the server renders it and
   * another when the browser hydrates it. See ../lib/relativeTime.ts.
   */
  renderedAt: number;
  /**
   * The locale numbers and times below are formatted in: the one the host
   * resolved for this request. Required for the reason `renderedAt` is — a view
   * that falls back to the renderer's own locale renders one string on the
   * server and another in the browser. See ../lib/locale.ts.
   */
  locale: string;
}) {
  if (error) {
    return (
      <div className="grid h-full place-items-center p-6">
        <WidgetError message={error} />
      </div>
    );
  }
  if (isLoading && !session) {
    return (
      <div className="flex h-full flex-col gap-4 p-5" aria-busy>
        <Skeleton className="h-10 w-2/3" />
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-12 w-full" />
        <Skeleton className="h-40 w-full" />
      </div>
    );
  }
  if (!session) {
    return (
      <div className="grid h-full place-items-center p-6">
        <WidgetEmpty message="Select a session to view its audit timeline" />
      </div>
    );
  }
  return (
    <DetailBody
      session={session}
      tokenReport={tokenReport ?? null}
      liveFindings={liveFindings ?? null}
      {...(linkHref ? { linkHref } : {})}
      {...(toolHref ? { toolHref } : {})}
      {...(onExpand ? { onExpand } : {})}
      {...(overlayClose ? { overlayClose } : {})}
      {...(transcript ? { transcript } : {})}
      {...(summaryBeside ? { summaryBeside } : {})}
      renderedAt={renderedAt}
      locale={locale}
    />
  );
}
