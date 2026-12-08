'use client';
import type { TranscriptTurn } from '@akasecurity/schema';
import { cn } from '@akasecurity/ui-kit';
import { type KeyboardEvent, type RefObject, useLayoutEffect, useRef, useState } from 'react';

import { formatNumber } from '../../lib/numberFormat.ts';
import { eventTime } from '../format.ts';
import { LeavingButton } from './load-feedback.tsx';
import { FOCUS } from './parts.tsx';

export interface TurnStripProps {
  turns: readonly TranscriptTurn[];
  /** A next page exists and can be asked for. */
  hasMore: boolean;
  onSelect: (turnId: string) => void;
  onLoadMore: () => void;
  /** The locale numbers and times are formatted in, as the host resolved it. */
  locale: string;
  /** A load is running: `Load more turns` stays, and does nothing. */
  busy?: boolean;
  /** Set when `Load more turns` leaves the page while it holds focus. */
  lostRef?: RefObject<boolean>;
  /** The focused segment left the page and none that was beside it remains. */
  onFocusLost?: () => void;
  /** Drawn inside a toolbar row: no band of its own, and 22 px tall. */
  inline?: boolean;
}

function turnLabel(turn: TranscriptTurn, index: number, locale: string): string {
  const { findingCount } = turn;
  return [
    `Turn ${formatNumber(index + 1, locale)}`,
    eventTime(turn.startedAt, locale),
    findingCount > 0 &&
      `${formatNumber(findingCount, locale)} ${findingCount === 1 ? 'finding' : 'findings'}`,
  ]
    .filter(Boolean)
    .join(', ');
}

function stepCount({ opener, steps }: TranscriptTurn): number {
  return Math.max(1, steps.length + (opener === null ? 0 : 1));
}

function moveFocus(event: KeyboardEvent<HTMLElement>): void {
  if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  const segments = [...event.currentTarget.querySelectorAll('button')];
  const at = segments.findIndex((s) => s === event.target);
  const to = new Map([
    ['ArrowLeft', at - 1],
    ['ArrowRight', at + 1],
    ['Home', 0],
    ['End', segments.length - 1],
  ]).get(event.key);
  if (at < 0 || to === undefined) return;
  event.preventDefault();
  segments[to]?.focus();
}

function nearestRemaining(
  before: readonly string[],
  lost: string,
  segments: ReadonlyMap<string, HTMLButtonElement>,
): HTMLButtonElement | undefined {
  const at = before.indexOf(lost);
  for (let away = 1; away < before.length; away += 1) {
    for (const id of [before[at + away], before[at - away]]) {
      const segment = id === undefined ? undefined : segments.get(id);
      if (segment !== undefined) return segment;
    }
  }
  return undefined;
}

/** One segment per loaded turn, as wide as the turn has steps. */
export function TurnStrip({
  turns,
  hasMore,
  onSelect,
  onLoadMore,
  locale,
  busy = false,
  lostRef,
  onFocusLost,
  inline = false,
}: TurnStripProps) {
  const ownLostRef = useRef(false);
  const [held, setHeld] = useState<string | null>(null);
  const tabStop = turns.some((t) => t.id === held) ? held : turns[0]?.id;

  const segments = useRef(new Map<string, HTMLButtonElement>());
  const before = useRef<readonly string[]>([]);
  // The turn whose segment was detached while it held focus.
  const lostId = useRef<string | null>(null);
  useLayoutEffect(() => {
    const lost = lostId.current;
    lostId.current = null;
    const was = before.current;
    before.current = turns.map((t) => t.id);
    const focus = document.activeElement;
    if (lost === null || (focus !== null && focus !== document.body)) return;
    const next = nearestRemaining(was, lost, segments.current);
    if (next === undefined) onFocusLost?.();
    else next.focus();
  }, [turns, onFocusLost]);

  if (turns.length === 0) return null;
  return (
    <div
      className={cn(
        'flex min-w-0 items-center gap-2',
        inline ? 'flex-1' : 'shrink-0 border-b border-border bg-surface px-4 py-1.5 max-sm:px-2',
      )}
    >
      <div
        role="group"
        aria-label="Turns"
        onKeyDown={moveFocus}
        className={cn('flex min-w-0 flex-1 gap-1 overflow-x-auto', inline ? 'p-0.5' : 'p-1')}
      >
        {turns.map((turn, index) => {
          const label = turnLabel(turn, index, locale);
          return (
            <button
              key={turn.id}
              ref={(el) => {
                if (el === null) return;
                const drawn = segments.current;
                drawn.set(turn.id, el);
                if (lostId.current === turn.id) lostId.current = null;
                return () => {
                  drawn.delete(turn.id);
                  if (document.activeElement === el) lostId.current = turn.id;
                };
              }}
              type="button"
              aria-label={label}
              title={label}
              tabIndex={turn.id === tabStop ? 0 : -1}
              onFocus={() => {
                setHeld(turn.id);
              }}
              onClick={() => {
                setHeld(turn.id);
                onSelect(turn.id);
              }}
              style={{ flexGrow: stepCount(turn), flexShrink: 0, flexBasis: 0, minWidth: 24 }}
              className={cn(
                'grid cursor-pointer place-items-center rounded-sm border p-0',
                inline ? 'h-5.5' : 'h-6',
                FOCUS,
                turn.findingCount > 0
                  ? 'border-sev-critical-ink bg-sev-critical-fill text-sev-critical-ink'
                  : 'border-text-3 bg-surface-3 text-text-3 hover:border-text',
              )}
            >
              {turn.findingCount > 0 && (
                <svg
                  viewBox="0 0 8 8"
                  fill="currentColor"
                  aria-hidden
                  focusable={false}
                  className="size-2"
                >
                  <path d="M4 0 8 4 4 8 0 4Z" />
                </svg>
              )}
            </button>
          );
        })}
      </div>
      {hasMore && (
        <LeavingButton
          lostRef={lostRef ?? ownLostRef}
          aria-disabled={busy}
          className={cn('shrink-0 focus-visible:outline-hidden', busy && 'cursor-default')}
          onClick={() => {
            if (!busy) onLoadMore();
          }}
        >
          Load more turns
        </LeavingButton>
      )}
    </div>
  );
}
