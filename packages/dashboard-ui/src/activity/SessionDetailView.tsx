'use client';
// Right pane: full detail for one session — header + meta grid, token/tool band,
// the audit timeline, and a source footer. Presentational (takes the session via
// props) and renders its own loading / error / empty states, so both apps share
// one behaviour. Token figures + time labels are derived from the semantic
// @akasecurity/schema `ActivitySession` (raw counts + ISO timestamps).
import type { ActivitySession, SessionTokenReport } from '@akasecurity/schema';
import { Button, cn, Skeleton } from '@akasecurity/ui-kit';
import { useState } from 'react';

import { formatNumber } from '../lib/numberFormat.ts';
import { ListIcon } from '../shared/icons.tsx';
import { Provider, PROVIDERS } from '../shared/Provider.tsx';
import { WidgetEmpty, WidgetError } from '../shared/widget-state.tsx';
import { SessionStatusBadge } from './atoms.tsx';
import type { BuildActivityLinkHref } from './AuditTimelineView.tsx';
import { CompactSessionDetail, type SessionTranscript } from './CompactSessionDetail.tsx';
import { CoworkGrantsSummary } from './CoworkGrantsSummary.tsx';
import { HARNESS_KIND } from './meta.ts';
import {
  CostByModel,
  Footer,
  type LiveFindings,
  MetaGrid,
  RECORD,
  RecordedEvents,
  type RecordProps,
  SessionActions,
  TokenBand,
} from './session-meta.tsx';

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
            {formatNumber(props.session.events.length, props.locale)}{' '}
            {props.session.events.length === 1 ? 'event' : 'events'}
          </span>
        </div>
        <RecordedEvents raw={rawOpen} {...props} />
      </div>
      <Footer harness={props.session.harness}>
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

interface DetailBodyProps {
  session: ActivitySession;
  tokenReport: SessionTokenReport | null;
  liveFindings: LiveFindings;
  linkHref?: BuildActivityLinkHref;
  toolHref?: (toolName: string) => string;
  onExpand?: () => void;
  overlayClose?: boolean;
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
}

function DetailBody({
  session,
  tokenReport,
  liveFindings,
  linkHref,
  toolHref,
  onExpand,
  overlayClose = false,
  renderedAt,
  locale,
}: DetailBodyProps) {
  const harness = PROVIDERS[session.harness];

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
          <SessionActions session={session} onExpand={onExpand} />
        </div>
        <MetaGrid
          session={session}
          liveFindings={liveFindings}
          renderedAt={renderedAt}
          locale={locale}
        />
      </div>

      {session.coworkGrants && (
        <CoworkGrantsSummary grants={session.coworkGrants} locale={locale} />
      )}

      <TokenBand session={session} tokenReport={tokenReport} toolHref={toolHref} locale={locale} />
      <CostByModel tokenReport={tokenReport} />

      <AuditRecord session={session} locale={locale} {...(linkHref ? { linkHref } : {})} />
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
  inspector,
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
  liveFindings?: LiveFindings;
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
  /** The session's recorded turns. Given, the view draws a compact two-line
   * header with the full meta grid behind a `Details` toggle, and opens on the
   * transcript with a switch to the audit log and the raw events. */
  transcript?: SessionTranscript;
  /** This view is the host's full-width inspector: the transcript's summary
   * column opens by default, and its choice is kept apart from the docked
   * pane's. Without `transcript` it changes nothing. */
  inspector?: boolean;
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
  const body = {
    session,
    tokenReport: tokenReport ?? null,
    liveFindings: liveFindings ?? null,
    ...(linkHref ? { linkHref } : {}),
    ...(toolHref ? { toolHref } : {}),
    ...(onExpand ? { onExpand } : {}),
    ...(overlayClose ? { overlayClose } : {}),
    renderedAt,
    locale,
  };
  if (transcript) {
    return (
      <CompactSessionDetail {...body} transcript={transcript} inspector={inspector ?? false} />
    );
  }
  return <DetailBody {...body} />;
}
