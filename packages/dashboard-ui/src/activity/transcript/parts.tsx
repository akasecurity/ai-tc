'use client';
import type { TranscriptAbsence, TranscriptPart, TranscriptStep } from '@akasecurity/schema';
import {
  Button,
  cn,
  Dialog,
  DialogBody,
  DialogClose,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@akasecurity/ui-kit';
import { type ReactNode, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';

import { formatNumber } from '../../lib/numberFormat.ts';
import { ChevronRightIcon } from '../../shared/icons.tsx';
import { eventTime } from '../format.ts';
import { type DiffLine, diffLines } from './model.ts';
import { drawsPart, type StepBodyPart } from './step-view.ts';

const FOLD_LINES = 12;
const FOLD_CHARS = 1200;

/** Class names of a keyboard focus outline. */
export const FOCUS =
  'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary';

/** Class names of a small text button inside a transcript. */
export const TEXT_BUTTON = cn(
  'cursor-pointer rounded-sm text-left font-ui text-xs font-semibold text-primary underline-offset-4 hover:underline',
  FOCUS,
);

/** The part whose whole text is asked for. */
export type WholeTextTarget = Pick<TranscriptPart, 'eventId' | 'textIndex'>;

/** Opens a part's whole text; focus returns to `opener` when it closes. */
export type ReadWhole = (target: WholeTextTarget, opener: HTMLElement) => void;

const ABSENCE_TEXT: Record<TranscriptAbsence, string | null> = {
  expired: 'Body expired',
  not_held: 'Text is not kept here',
  not_recorded: null,
};

/** The start of a text, as much of it as a folded part shows. */
export function foldText(text: string): string {
  const splitsPair = /^[\uD800-\uDBFF][\uDC00-\uDFFF]$/.test(
    text.slice(FOLD_CHARS - 1, FOLD_CHARS + 1),
  );
  const head = text.slice(0, splitsPair ? FOLD_CHARS - 1 : FOLD_CHARS);
  let end = -1;
  for (let line = 0; line < FOLD_LINES; line += 1) {
    end = head.indexOf('\n', end + 1);
    if (end < 0) return head;
  }
  return end === text.length - 1 ? text : head.slice(0, end);
}

const DIFF_SIGN: Record<DiffLine['kind'], string> = { add: '+', del: '-', context: '', meta: '' };

/** Class names of each kind of diff line. */
export type DiffClasses = Record<DiffLine['kind'], string>;

const DIFF_CLASS: DiffClasses = {
  add: 'bg-ok-fill text-text',
  del: 'bg-sev-critical-fill text-text',
  context: '',
  meta: 'text-text-3',
};

// Draws the first `length` characters of a patch, reading each line in the whole patch.
function DiffText({
  text,
  length,
  classes,
}: {
  text: string;
  length: number;
  classes: DiffClasses;
}) {
  const lines = useMemo(() => diffLines(text), [text]);
  const rows: ReactNode[] = [];
  let used = 0;
  for (const [index, line] of lines.entries()) {
    if (used >= length) break;
    const whole = `${DIFF_SIGN[line.kind]}${line.text}`;
    rows.push(
      <span key={index} data-diff={line.kind} className={cn('block', classes[line.kind])}>
        {`${whole.slice(0, length - used)}\n`}
      </span>,
    );
    used += whole.length + 1;
  }
  return <>{rows}</>;
}

export function AbsenceText({ absence }: { absence: TranscriptAbsence | null }) {
  const words = absence === null ? null : ABSENCE_TEXT[absence];
  return words === null ? null : <p className="font-ui text-xs italic text-text-2">{words}</p>;
}

/** A part's recorded text, folded when it is long, or why there is none. */
export function PartText({
  part,
  locale,
  onReadWhole,
  className,
  diffClass = DIFF_CLASS,
}: {
  part: TranscriptPart;
  locale: string;
  onReadWhole: ReadWhole;
  className?: string | undefined;
  diffClass?: DiffClasses | undefined;
}) {
  const [expanded, setExpanded] = useState(false);
  if (!drawsPart(part)) return null;
  const { text } = part;
  if (text === null) return <AbsenceText absence={part.absence} />;

  const head = foldText(text);
  const folds = head.length < text.length;
  const visible = expanded ? text : head;
  return (
    <div className="flex min-w-0 flex-col items-start gap-1">
      <pre className={cn('w-full min-w-0 whitespace-pre-wrap wrap-anywhere', className)}>
        {part.format === 'patch' ? (
          <DiffText text={text} length={visible.length} classes={diffClass} />
        ) : (
          visible
        )}
      </pre>
      {folds && (
        <button
          type="button"
          aria-expanded={expanded}
          className={TEXT_BUTTON}
          onClick={() => {
            setExpanded((v) => !v);
          }}
        >
          {expanded ? 'Show less' : 'Show more'}
        </button>
      )}
      {part.truncatedFrom !== null && (
        <button
          type="button"
          className={TEXT_BUTTON}
          onClick={(event) => {
            onReadWhole({ eventId: part.eventId, textIndex: part.textIndex }, event.currentTarget);
          }}
        >
          {`Show whole text (${formatNumber(part.truncatedFrom, locale)} characters)`}
        </button>
      )}
    </div>
  );
}

/** A labelled line that starts folded and expands to its children. */
export function Fold({
  label,
  className,
  children,
}: {
  label: string;
  className?: string | undefined;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="min-w-0">
      <button
        type="button"
        aria-expanded={open}
        className={cn(
          'inline-flex max-w-full cursor-pointer items-center gap-1 rounded-sm text-left hover:underline',
          FOCUS,
          className,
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
        <span className="min-w-0 wrap-anywhere">{label}</span>
      </button>
      {open && <div className="mt-1.5 min-w-0">{children}</div>}
    </div>
  );
}

/** Every drawn part of a step, in order, with its heading or its own fold. */
export function StepBody({
  body,
  locale,
  onReadWhole,
  textClass,
  headingClass,
  foldClass,
  outputClass = textClass,
  diffClass,
  outputMark,
}: {
  body: readonly StepBodyPart[];
  locale: string;
  onReadWhole: ReadWhole;
  textClass: string;
  headingClass: string;
  foldClass: string;
  outputClass?: string | undefined;
  diffClass?: DiffClasses | undefined;
  /** A glyph drawn beside each output part, hidden from assistive technology. */
  outputMark?: { glyph: string; className: string } | undefined;
}) {
  if (body.length === 0) return null;
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      {body.map(({ key, part, heading, foldLabel }) => {
        const isOutput = part.role === 'output';
        const text = (
          <PartText
            part={part}
            locale={locale}
            onReadWhole={onReadWhole}
            className={isOutput ? outputClass : textClass}
            diffClass={diffClass}
          />
        );
        if (foldLabel !== null) {
          return (
            <Fold key={key} label={foldLabel} className={foldClass}>
              {text}
            </Fold>
          );
        }
        const content = (
          <>
            {heading !== null && <p className={headingClass}>{heading}</p>}
            {text}
          </>
        );
        if (isOutput && outputMark !== undefined) {
          return (
            <div key={key} className="grid min-w-0 grid-cols-[2ch_minmax(0,1fr)] gap-x-1">
              <span aria-hidden className={outputMark.className}>
                {outputMark.glyph}
              </span>
              <div className="min-w-0">{content}</div>
            </div>
          );
        }
        return (
          <div key={key} className="min-w-0">
            {content}
          </div>
        );
      })}
    </div>
  );
}

/** A call's status in words, for assistive technology only. */
export function StatusWords({ status }: { status: TranscriptStep['status'] }) {
  if (status === 'ok') return <span className="sr-only">Succeeded: </span>;
  if (status === 'error') return <span className="sr-only">Failed: </span>;
  return null;
}

export function StepTime({
  occurredAt,
  locale,
  className,
}: {
  occurredAt: string;
  locale: string;
  className?: string | undefined;
}) {
  return (
    <time dateTime={occurredAt} className={cn('shrink-0 whitespace-nowrap', className)}>
      {eventTime(occurredAt, locale)}
    </time>
  );
}

export interface WholeTextAnswer {
  text: string | null;
  absence: TranscriptAbsence | null;
}

type WholeTextState =
  | { status: 'loading' }
  | { status: 'failed' }
  | { status: 'ready'; text: string }
  | { status: 'absent'; absence: TranscriptAbsence };

export interface WholeText {
  current: { target: WholeTextTarget; state: WholeTextState } | null;
  open: ReadWhole;
  retry: () => void;
  close: () => void;
  /** Puts focus back on the control that opened the text. */
  restoreFocus: () => void;
}

function stateOf(answer: WholeTextAnswer | null): WholeTextState {
  if (answer === null) return { status: 'failed' };
  const { text, absence } = answer;
  if (text !== null) return { status: 'ready', text };
  return absence === null ? { status: 'failed' } : { status: 'absent', absence };
}

/** Reads one part's whole text at a time. An answer to an earlier read is ignored. */
export function useWholeText(
  readWhole: (target: WholeTextTarget) => Promise<WholeTextAnswer | null>,
): WholeText {
  const [current, setCurrent] = useState<WholeText['current']>(null);
  const request = useRef(0);
  const opener = useRef<HTMLElement | null>(null);

  useEffect(
    () => () => {
      request.current += 1;
    },
    [],
  );

  const read = useCallback(
    (target: WholeTextTarget) => {
      request.current += 1;
      const mine = request.current;
      setCurrent({ target, state: { status: 'loading' } });
      const answerOnce = async (): Promise<void> => {
        let answer: WholeTextAnswer | null;
        try {
          answer = await readWhole(target);
        } catch {
          answer = null;
        }
        if (request.current !== mine) return;
        setCurrent({ target, state: stateOf(answer) });
      };
      void answerOnce();
    },
    [readWhole],
  );

  const open = useCallback<ReadWhole>(
    (target, from) => {
      opener.current = from;
      read(target);
    },
    [read],
  );

  const retry = () => {
    if (current !== null) read(current.target);
  };

  const close = useCallback(() => {
    request.current += 1;
    setCurrent(null);
  }, []);

  const restoreFocus = useCallback(() => {
    opener.current?.focus();
    opener.current = null;
  }, []);

  return { current, open, retry, close, restoreFocus };
}

/** The whole recorded text of the part {@link useWholeText} has open. */
export function WholeTextDialog({ whole }: { whole: WholeText }) {
  const { current } = whole;
  const titleId = useId();
  return (
    <Dialog
      open={current !== null}
      onOpenChange={(open) => {
        if (!open) whole.close();
      }}
    >
      {current !== null && (
        <DialogContent
          aria-describedby={undefined}
          className="w-[calc(100vw-2rem)] max-w-3xl"
          onCloseAutoFocus={whole.restoreFocus}
        >
          <DialogHeader>
            <DialogTitle>
              <span id={titleId}>Recorded text</span>
            </DialogTitle>
          </DialogHeader>
          <DialogBody
            role="region"
            aria-labelledby={titleId}
            aria-busy={current.state.status === 'loading'}
            tabIndex={0}
            className="focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-primary"
          >
            <WholeTextBody state={current.state} onRetry={whole.retry} />
          </DialogBody>
          <DialogFooter>
            <DialogClose asChild>
              <Button variant="outline" className="focus-visible:outline-hidden">
                Close
              </Button>
            </DialogClose>
          </DialogFooter>
        </DialogContent>
      )}
    </Dialog>
  );
}

function WholeTextBody({ state, onRetry }: { state: WholeTextState; onRetry: () => void }) {
  switch (state.status) {
    case 'loading':
      return (
        <p role="status" className="text-xs text-text-3">
          Loading
        </p>
      );
    case 'failed':
      return (
        <div className="flex flex-col items-start gap-2">
          <p role="alert" className="text-xs text-text-2">
            Could not read the recorded text. Try again.
          </p>
          <button type="button" className={TEXT_BUTTON} onClick={onRetry}>
            Retry
          </button>
        </div>
      );
    case 'absent':
      return state.absence === 'not_recorded' ? (
        <p className="text-xs italic text-text-2">No text was recorded</p>
      ) : (
        <AbsenceText absence={state.absence} />
      );
    case 'ready':
      return (
        <pre className="whitespace-pre-wrap font-mono text-xs leading-relaxed text-text wrap-anywhere">
          {state.text}
        </pre>
      );
  }
}
