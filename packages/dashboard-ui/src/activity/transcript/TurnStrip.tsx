'use client';
import type { TranscriptTurn } from '@akasecurity/schema';
import { cn } from '@akasecurity/ui-kit';
import { type KeyboardEvent, type RefObject, useRef, useState } from 'react';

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

/** One segment per loaded turn, as wide as the turn has steps. */
export function TurnStrip({
  turns,
  hasMore,
  onSelect,
  onLoadMore,
  locale,
  busy = false,
  lostRef,
}: TurnStripProps) {
  const ownLostRef = useRef(false);
  const [held, setHeld] = useState<string | null>(null);
  const tabStop = turns.some((t) => t.id === held) ? held : turns[0]?.id;

  if (turns.length === 0) return null;
  return (
    <div className="flex min-w-0 shrink-0 items-center gap-2 border-b border-border bg-surface px-4 py-1.5 max-sm:px-2">
      <div
        role="group"
        aria-label="Turns"
        onKeyDown={moveFocus}
        className="flex min-w-0 flex-1 gap-1 overflow-x-auto p-1"
      >
        {turns.map((turn, index) => {
          const label = turnLabel(turn, index, locale);
          return (
            <button
              key={turn.id}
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
              style={{ flexGrow: stepCount(turn), flexShrink: 0, flexBasis: 0, minWidth: 10 }}
              className={cn(
                'grid h-6 cursor-pointer place-items-center rounded-sm border p-0',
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
