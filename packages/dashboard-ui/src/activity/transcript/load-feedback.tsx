'use client';
import type { TranscriptTurn } from '@akasecurity/schema';
import { Button, type ButtonProps } from '@akasecurity/ui-kit';
import { type RefObject, useLayoutEffect, useRef, useState } from 'react';

import { formatNumber } from '../../lib/numberFormat.ts';

type Turns = readonly TranscriptTurn[];

/** A button that sets `lost` when it leaves the page while it holds focus. */
export function LeavingButton({
  lost,
  ...props
}: Omit<ButtonProps, 'ref'> & { lost: RefObject<boolean> }) {
  const ref = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    const button = ref.current;
    return () => {
      if (button !== null && document.activeElement === button) lost.current = true;
    };
  }, [lost]);
  return <Button ref={ref} variant="outline" size="sm" data-load-control="" {...props} />;
}

function firstNewTurn(before: ReadonlyMap<string, number>, turns: Turns): string | null {
  const added = turns.find((t) => !before.has(t.id));
  const grown = turns.find((t) => t.steps.length > (before.get(t.id) ?? 0));
  return (added ?? grown)?.id ?? null;
}

/**
 * When a focused load control leaves the page, moves focus to the first turn the
 * same update added, else to the control now shown, else to the scroll body. Focus
 * held by the scroll body moves on when a turn or a control arrives.
 */
export function useLoadFocus(turns: Turns): {
  bodyRef: RefObject<HTMLDivElement | null>;
  lost: RefObject<boolean>;
} {
  const bodyRef = useRef<HTMLDivElement>(null);
  const lost = useRef(false);
  const waiting = useRef(false);
  const before = useRef<ReadonlyMap<string, number>>(new Map());

  useLayoutEffect(() => {
    const body = bodyRef.current;
    const newId = firstNewTurn(before.current, turns);
    before.current = new Map(turns.map((t) => [t.id, t.steps.length]));
    if (body === null) return;
    if (document.activeElement !== body) waiting.current = false;
    if (!lost.current && !waiting.current) return;
    lost.current = false;
    const turn =
      newId === null
        ? undefined
        : [...body.querySelectorAll<HTMLElement>('[data-turn-id]')].find(
            (el) => el.getAttribute('data-turn-id') === newId,
          );
    const target = turn ?? body.querySelector<HTMLElement>('[data-load-control]');
    waiting.current = target === null;
    (target ?? body).focus();
  });

  return { bodyRef, lost };
}

/** Says politely how many turns were added to those already shown. */
export function TurnsAdded({ turns, locale }: { turns: Turns; locale: string }) {
  const [seen, setSeen] = useState(turns);
  const [added, setAdded] = useState({ count: 0, sequence: 0 });
  if (seen !== turns) {
    setSeen(turns);
    const held = new Set(seen.map((t) => t.id));
    const [first] = turns;
    const sameSession = first !== undefined && held.has(first.id);
    const count = sameSession ? turns.filter((t) => !held.has(t.id)).length : 0;
    if (count > 0) setAdded({ count, sequence: added.sequence + 1 });
    else if (!sameSession) setAdded({ count: 0, sequence: added.sequence });
  }
  return (
    <div aria-live="polite" className="sr-only">
      {added.count > 0 && (
        <span key={added.sequence}>
          {`${formatNumber(added.count, locale)} more ${added.count === 1 ? 'turn' : 'turns'} loaded`}
        </span>
      )}
    </div>
  );
}
