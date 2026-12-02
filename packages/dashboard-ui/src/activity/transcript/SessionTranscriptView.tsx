'use client';
import type { Harness, TranscriptStep, TranscriptTurn } from '@akasecurity/schema';
import { cn, Skeleton } from '@akasecurity/ui-kit';
import { memo, useCallback, useEffect, useMemo } from 'react';

import { formatNumber } from '../../lib/numberFormat.ts';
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
  type WholeTextTarget,
} from './parts.tsx';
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
  /** Reads one part's whole text. Null is a failed read. */
  readWhole: (target: WholeTextTarget) => Promise<WholeTextAnswer | null>;
  linkHref?: BuildActivityLinkHref;
  /** Called when the view mounts; what it returns is called when it unmounts. */
  onShown?: (() => () => void) | undefined;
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
    <div data-step-id={step.id} className="min-w-0">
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
        const key = `run ${group.steps[0]?.id ?? ''}`;
        const fold = (
          <Fold
            key={key}
            label={`${formatNumber(group.steps.length, locale)} ${group.tool} calls`}
            className={theme.run}
          >
            <div className="flex flex-col gap-2">
              {group.steps.map((step) => (
                <StepItem key={step.id} step={step} context={context} />
              ))}
            </div>
          </Fold>
        );
        if (theme.RunHead === undefined) return fold;
        return (
          <div key={key} className="flex min-w-0 items-start gap-x-2">
            <theme.RunHead tool={group.tool} />
            <div className="min-w-0 flex-1">{fold}</div>
          </div>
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
  onShown,
}: SessionTranscriptViewProps) {
  useEffect(() => onShown?.(), [onShown]);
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
  const selectTurn = useCallback(
    (turnId: string) => {
      const body = bodyRef.current;
      const turn = body === null ? undefined : turnElement(body, turnId);
      if (body === null || turn === undefined) return;
      const bodyTop = body.getBoundingClientRect().top + body.clientTop;
      const top = body.scrollTop + turn.getBoundingClientRect().top - bodyTop;
      const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      body.scrollTo({ top, behavior: still ? 'instant' : 'smooth' });
      turn.focus({ preventScroll: true });
    },
    [bodyRef],
  );
  const focusBody = useCallback(() => {
    bodyRef.current?.focus();
  }, [bodyRef]);

  return (
    <div className="flex h-full min-h-0 min-w-0 flex-col">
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
      <WholeTextDialog whole={whole} />
    </div>
  );
}
