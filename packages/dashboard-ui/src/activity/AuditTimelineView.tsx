// The audit-log timeline: a vertical rail of events, each with a tinted node,
// timestamp, title + badges, and detail line. Presentational — takes events via props.
import type { ActivityLink, AuditEvent } from '@akasecurity/schema';
import { Badge, Button, cn, SeverityBadge } from '@akasecurity/ui-kit';

import { AlertIcon, ArrowUpRightIcon, ShieldCheckIcon } from '../shared/icons.tsx';
import { eventTime } from './format.ts';
import { EVENT_META, LINK_LABEL, TOOL_META, UNKNOWN_EVENT_META } from './meta.ts';

/**
 * Host-supplied href builder for an event's cross-referencing deep link
 * (`event.link` + `event.targetId` → the linked surface's URL). Returning null
 * suppresses the link for that event; omitting the prop suppresses all of them —
 * the view never renders a link target it can't navigate to.
 */
export type BuildActivityLinkHref = (link: ActivityLink, targetId: string | null) => string | null;

function EventRow({
  event,
  first,
  last,
  linkHref,
  locale,
}: {
  event: AuditEvent;
  first: boolean;
  last: boolean;
  linkHref?: BuildActivityLinkHref;
  locale: string;
}) {
  // A newer backend can send a kind this build has no entry for.
  const meta = Object.hasOwn(EVENT_META, event.kind) ? EVENT_META[event.kind] : UNKNOWN_EVENT_META;
  const Icon =
    event.kind === 'tool' && event.tool ? (TOOL_META[event.tool] ?? meta.icon) : meta.icon;
  const pulse = event.kind === 'active';
  const mono = event.kind === 'tool' || event.kind === 'commit';
  const linkLabel = event.link ? LINK_LABEL[event.link] : null;
  const href = event.link && linkHref ? linkHref(event.link, event.targetId) : null;

  return (
    <div className="grid grid-cols-[60px_24px_1fr] gap-x-3">
      <div className="whitespace-nowrap pt-1.5 text-right font-mono text-label text-text-3">
        {eventTime(event.occurredAt, locale)}
      </div>
      <div className="relative flex justify-center">
        {!(first && last) && (
          <span
            className={cn(
              'absolute left-1/2 w-px -translate-x-1/2 bg-border',
              first ? 'bottom-0 top-3' : last ? 'top-0 h-3' : 'inset-y-0',
            )}
          />
        )}
        <span
          className={cn(
            'relative z-10 grid size-6 place-items-center rounded-md ring-2 ring-surface',
            meta.fill,
            meta.text,
          )}
        >
          {pulse && (
            <span className="absolute inset-0 animate-ping rounded-md bg-current opacity-30" />
          )}
          <Icon aria-hidden focusable={false} className="relative size-3.5" />
        </span>
      </div>
      <div className={cn('pt-0.5', last ? 'pb-0' : 'pb-4.5')}>
        <div className="flex flex-wrap items-center gap-2">
          {/* An expired body leaves nothing to title the row with. Saying so is
              the point: a blank line reads as a bug, while "Body expired" reads
              as the retention setting doing what it was switched on to do. The
              event, its badges and everything it links to are all still here. */}
          {event.bodyExpired ? (
            <span className="text-ui font-semibold text-text-2 italic">Body expired</span>
          ) : (
            <span className="text-ui font-semibold text-text">{event.title}</span>
          )}
          {event.severity && <SeverityBadge severity={event.severity} />}
          {event.flagged && (
            <Badge variant="critical" className="h-6 gap-1.5">
              <AlertIcon aria-hidden focusable={false} className="size-3" />
              Flagged
            </Badge>
          )}
          {event.internal && (
            <Badge variant="primary" className="h-6 gap-1.5">
              <ShieldCheckIcon aria-hidden focusable={false} className="size-3" />
              Internal
            </Badge>
          )}
        </div>
        <div className={cn('mt-0.5 text-xs text-text-2', mono && 'font-mono')}>
          {event.detail}
          {linkLabel && href && (
            <Button asChild variant="link" tone="primary" className="ml-2 text-xs font-normal">
              <a href={href}>
                Open in {linkLabel}
                <ArrowUpRightIcon aria-hidden focusable={false} />
              </a>
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}

export function AuditTimelineView({
  events,
  linkHref,
  locale,
}: {
  events: AuditEvent[];
  /** Optional — see BuildActivityLinkHref; without it events render no deep links. */
  linkHref?: BuildActivityLinkHref;
  /**
   * The locale numbers and times on the timeline are formatted in: the one the host
   * resolved for this request. Required for the reason `renderedAt` is — a view
   * that falls back to the renderer's own locale renders one string on the
   * server and another in the browser. See ../lib/locale.ts.
   */
  locale: string;
}) {
  return (
    <div>
      {events.map((event, i) => (
        <EventRow
          key={event.id}
          event={event}
          first={i === 0}
          last={i === events.length - 1}
          locale={locale}
          {...(linkHref ? { linkHref } : {})}
        />
      ))}
    </div>
  );
}
