'use client';
import type { Harness, TranscriptStep, TranscriptTurn } from '@akasecurity/schema';
import { cn, Skeleton } from '@akasecurity/ui-kit';
import { memo, type ReactNode, useCallback, useMemo, useState } from 'react';

import { formatNumber } from '../../lib/numberFormat.ts';
import { ChevronRightIcon } from '../../shared/icons.tsx';
import { WidgetEmpty } from '../../shared/widget-state.tsx';
import type { BuildActivityLinkHref } from '../AuditTimelineView.tsx';
import { AkaNotes } from './AkaNote.tsx';
import { LeavingButton, turnElement, TurnsAdded, useLoadFocus } from './load-feedback.tsx';
import { captureNote, groupSteps } from './model.ts';
import {
  FOCUS,
  Fold,
  type ReadWhole,
  useWholeText,
  type WholeTextAnswer,
  WholeTextDialog,
} from './parts.tsx';
import { SessionSidePanel } from './SessionSidePanel.tsx';
import { themeFor } from './themes/index.ts';
import type { TranscriptTheme } from './themes/types.ts';
import { TurnStrip } from './TurnStrip.tsx';

export interface SessionTranscriptViewProps {
  harness: Harness;
  turns: readonly TranscriptTurn[];
  /** A next page exists. */
  hasMore: boolean;
  state: 'loading' | 'ready' | 'error';
  loadingMore: boolean;
  /** The locale numbers and times are formatted in, as the host resolved it. */
  locale: string;
  onLoadMore: () => void;
  onRetry: () => void;
  /** Reads one row's whole text. Null is a failed read. */
  readWhole: (eventId: string) => Promise<WholeTextAnswer | null>;
  linkHref?: BuildActivityLinkHref;
  /**
   * Draws a session summary: `collapsed` as a closed disclosure below 1180 px
   * wide, `beside` that and a column beside the transcript from 1180 px.
   */
  summary?: 'collapsed' | 'beside' | undefined;
}

interface StepContext {
  theme: TranscriptTheme;
  locale: string;
  onReadWhole: ReadWhole;
  linkHref?: BuildActivityLinkHref | undefined;
}

function StepItem({ step, context }: { step: TranscriptStep; context: StepContext }) {
  const { theme, locale, onReadWhole, linkHref } = context;
  return (
    <div data-step-id={step.id} tabIndex={-1} className={cn('min-w-0 rounded-sm', FOCUS)}>
      <theme.Step
        step={step}
        locale={locale}
        onReadWhole={onReadWhole}
        notes={
          <AkaNotes
            findings={step.findings}
            exceptionApplied={step.exceptionApplied}
            locale={locale}
            {...(linkHref ? { linkHref } : {})}
          />
        }
      />
    </div>
  );
}

const TurnSection = memo(function TurnSection({
  turn,
  index,
  continues,
  context,
}: {
  turn: TranscriptTurn;
  index: number;
  continues: boolean;
  context: StepContext;
}) {
  const { theme, locale } = context;
  const groups = useMemo(() => groupSteps(turn.steps), [turn.steps]);
  return (
    <section
      data-turn-id={turn.id}
      tabIndex={-1}
      aria-label={`Turn ${formatNumber(index + 1, locale)}`}
      className={cn('min-w-0 rounded-sm', FOCUS, theme.turn)}
    >
      {turn.opener !== null && <StepItem step={turn.opener} context={context} />}
      {groups.map((group) => {
        if (group.kind === 'step') {
          return <StepItem key={group.step.id} step={group.step} context={context} />;
        }
        return (
          <Fold
            key={`run ${group.steps[0]?.id ?? ''}`}
            label={`${formatNumber(group.steps.length, locale)} ${group.tool} calls`}
            className="text-xs text-text-2"
          >
            <div className="flex flex-col gap-2">
              {group.steps.map((step) => (
                <StepItem key={step.id} step={step} context={context} />
              ))}
            </div>
          </Fold>
        );
      })}
      {continues && <p className="text-xs text-text-3">This turn continues on the next page.</p>}
    </section>
  );
});

/** A recorded session as turns and steps, drawn in its source's theme. */
export function SessionTranscriptView({
  harness,
  turns,
  hasMore,
  state,
  loadingMore,
  locale,
  onLoadMore,
  onRetry,
  readWhole,
  linkHref,
  summary,
}: SessionTranscriptViewProps) {
  const theme = themeFor(harness);
  const whole = useWholeText(readWhole);
  const onReadWhole = whole.open;
  const context = useMemo<StepContext>(
    () => ({ theme, locale, onReadWhole, linkHref }),
    [theme, locale, onReadWhole, linkHref],
  );
  const busy = loadingMore || state === 'loading';
  const { bodyRef, lostRef, stopWaiting } = useLoadFocus(turns, busy);
  const offersMore = state !== 'error' && hasMore;
  const reveal = useCallback(
    (find: (body: HTMLElement) => HTMLElement | undefined) => {
      const body = bodyRef.current;
      const target = body === null ? undefined : find(body);
      if (body === null || target === undefined) return;
      const bodyTop = body.getBoundingClientRect().top + body.clientTop;
      const top = body.scrollTop + target.getBoundingClientRect().top - bodyTop;
      const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      body.scrollTo({ top, behavior: still ? 'instant' : 'smooth' });
      target.focus({ preventScroll: true });
    },
    [bodyRef],
  );
  const selectTurn = useCallback(
    (turnId: string) => {
      reveal((body) => turnElement(body, turnId));
    },
    [reveal],
  );
  const selectStep = useCallback(
    (stepId: string) => {
      reveal((body) => stepElement(body, stepId));
    },
    [reveal],
  );
  const focusBody = useCallback(() => {
    bodyRef.current?.focus();
  }, [bodyRef]);

  const panel =
    summary === undefined ? null : (
      <SessionSidePanel
        turns={turns}
        hasMore={hasMore}
        onSelectStep={selectStep}
        locale={locale}
        linkHref={linkHref}
      />
    );

  return (
    <div className="flex h-full min-h-0 min-w-0">
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        {panel !== null && <SummaryDisclosure>{panel}</SummaryDisclosure>}
        <TurnsAdded turns={turns} locale={locale} />
        <TurnStrip
          turns={turns}
          hasMore={offersMore}
          onSelect={selectTurn}
          onLoadMore={onLoadMore}
          locale={locale}
          busy={busy}
          lostRef={lostRef}
          onFocusLost={focusBody}
        />
        <div
          ref={bodyRef}
          role="region"
          aria-label="Session transcript"
          tabIndex={0}
          aria-busy={busy}
          onKeyDown={stopWaiting}
          onPointerDown={stopWaiting}
          onWheel={stopWaiting}
          className={cn(
            'min-h-0 min-w-0 flex-1 overflow-x-hidden overflow-y-auto',
            FOCUS,
            'focus-visible:-outline-offset-2',
            theme.shell,
          )}
        >
          <p className="mb-4 text-xs text-text-3">{captureNote(harness)}</p>
          {turns.map((turn, index) => (
            <TurnSection
              key={turn.id}
              turn={turn}
              index={index}
              continues={hasMore && turn.continued && index === turns.length - 1}
              context={context}
            />
          ))}
          {state === 'loading' && turns.length === 0 && (
            <div className="flex flex-col gap-4">
              <Skeleton className="h-16 w-full motion-reduce:animate-none" />
              <Skeleton className="h-6 w-2/3 motion-reduce:animate-none" />
              <Skeleton className="h-24 w-full motion-reduce:animate-none" />
            </div>
          )}
          {state === 'ready' && turns.length === 0 && !hasMore && (
            <WidgetEmpty message="No recorded steps in this session" />
          )}
          {state === 'error' && (
            <div className="flex flex-wrap items-center gap-3">
              <p role="alert" className="text-xs text-text-2">
                Could not read this session’s steps.
              </p>
              <LeavingButton
                lostRef={lostRef}
                className="focus-visible:outline-hidden"
                onClick={onRetry}
              >
                Retry
              </LeavingButton>
            </div>
          )}
          {offersMore && (
            <div>
              <LeavingButton
                lostRef={lostRef}
                aria-disabled={busy}
                className={cn('focus-visible:outline-hidden', busy && 'cursor-default')}
                onClick={() => {
                  if (!busy) onLoadMore();
                }}
              >
                {loadingMore ? 'Loading more' : 'Load more'}
              </LeavingButton>
            </div>
          )}
        </div>
      </div>
      {summary === 'beside' && (
        <aside
          aria-label="Session summary"
          className="hidden w-70 shrink-0 flex-col overflow-y-auto border-l border-border px-4 py-4 min-[1180px]:flex"
        >
          {panel}
        </aside>
      )}
      <WholeTextDialog whole={whole} />
    </div>
  );
}

function stepElement(body: ParentNode, id: string): HTMLElement | undefined {
  return [...body.querySelectorAll<HTMLElement>('[data-step-id]')].find(
    (el) => el.getAttribute('data-step-id') === id,
  );
}

/** The session summary behind a closed disclosure, below 1180 px wide. */
function SummaryDisclosure({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="shrink-0 border-b border-border px-5 py-2 min-[1180px]:hidden">
      <button
        type="button"
        aria-expanded={open}
        className={cn(
          'inline-flex cursor-pointer items-center gap-1 rounded-sm text-xs font-semibold text-text-2 hover:underline',
          FOCUS,
        )}
        onClick={() => {
          setOpen((v) => !v);
        }}
      >
        <ChevronRightIcon
          aria-hidden
          focusable={false}
          className={cn('size-3 shrink-0', open && 'rotate-90')}
        />
        Session summary
      </button>
      {open && <div className="mt-2 max-h-80 overflow-y-auto pb-2">{children}</div>}
    </div>
  );
}
