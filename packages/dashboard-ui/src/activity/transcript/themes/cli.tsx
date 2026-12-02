'use client';
import type { TranscriptStep } from '@akasecurity/schema';
import { cn } from '@akasecurity/ui-kit';
import type { ReactNode } from 'react';

import { type DiffClasses, Fold, StatusWords, StepBody, StepTime } from '../parts.tsx';
import { type StepView, viewOf } from '../step-view.ts';
import type { StepProps } from './types.ts';

/** The class names a terminal-style theme draws with. */
export interface CliClasses {
  text: string;
  muted: string;
  /** The band behind a prompt. */
  band: string;
  ok: string;
  err: string;
  diff: DiffClasses;
}

/** The glyphs a terminal-style theme marks its steps with. */
export interface CliGlyphs {
  prompt: string;
  step: string;
  /** Drawn in place of `step` for a step that failed, so failure is not told by colour alone. */
  failed: string;
  output: string;
}

/** The words and marks drawn on the line that heads a call. */
export type CallHead = (props: { step: TranscriptStep; view: StepView }) => ReactNode;

interface CliLook {
  classes: CliClasses;
  glyphs: CliGlyphs;
  CallHead: CallHead;
}

type ShapeProps = StepProps & { view: StepView; look: CliLook };

const ROW = 'grid min-w-0 grid-cols-[2ch_minmax(0,1fr)_auto] items-baseline gap-x-1';
const TIME = 'pl-2 text-label font-normal tabular-nums';
// A time placed before the text in reading order, drawn at the line's end.
const LEADING_TIME = 'col-start-3 row-start-1';
const CONTENT = 'col-start-2 row-start-1 flex min-w-0 flex-col gap-1';
const BODY = 'col-start-2 col-end-4 flex min-w-0 flex-col gap-1 empty:hidden';

function Glyph({ glyph, className }: { glyph: string; className: string }) {
  return (
    <span aria-hidden className={cn('select-none', className)}>
      {glyph}
    </span>
  );
}

function Body({
  view,
  locale,
  onReadWhole,
  look,
  emphasis = false,
  call = false,
}: Pick<ShapeProps, 'view' | 'locale' | 'onReadWhole' | 'look'> & {
  emphasis?: boolean;
  /** Marks and mutes the output, as a terminal draws a call's result. */
  call?: boolean;
}) {
  const { classes, glyphs } = look;
  return (
    <StepBody
      body={view.body}
      locale={locale}
      onReadWhole={onReadWhole}
      textClass={cn('text-xs leading-relaxed', classes.text, emphasis && 'font-medium')}
      outputClass={call ? cn('text-xs leading-relaxed', classes.muted) : undefined}
      headingClass={cn('text-label', classes.muted)}
      foldClass={cn('text-xs', classes.muted)}
      diffClass={classes.diff}
      outputMark={call ? { glyph: glyphs.output, className: classes.muted } : undefined}
    />
  );
}

function Details({ values, className }: { values: readonly string[]; className: string }) {
  return values.map((value, index) => (
    <span key={index} className={cn('whitespace-pre-wrap wrap-anywhere', className)}>
      {value}
    </span>
  ));
}

function Prompt({ step, view, locale, notes, onReadWhole, look }: ShapeProps) {
  const { classes, glyphs } = look;
  return (
    <div className="flex flex-col gap-1.5">
      <div className={cn(ROW, 'rounded-sm px-2 py-1.5', classes.band)}>
        <Glyph glyph={glyphs.prompt} className={classes.muted} />
        <StepTime
          occurredAt={step.occurredAt}
          locale={locale}
          className={cn(TIME, LEADING_TIME, classes.muted)}
        />
        <div className={CONTENT}>
          <span className="sr-only">{view.label}</span>
          {view.details.length > 0 && (
            <div className="flex min-w-0 flex-wrap gap-x-2">
              <Details values={view.details} className={classes.muted} />
            </div>
          )}
          <Body view={view} locale={locale} onReadWhole={onReadWhole} look={look} emphasis />
        </div>
      </div>
      <div className="ml-[calc(2ch+0.75rem)] min-w-0 empty:hidden">{notes}</div>
    </div>
  );
}

function Reply({ step, view, locale, notes, onReadWhole, look }: ShapeProps) {
  const { classes, glyphs } = look;
  return (
    <div className={ROW}>
      <Glyph glyph={glyphs.step} className={classes.text} />
      <StepTime
        occurredAt={step.occurredAt}
        locale={locale}
        className={cn(TIME, LEADING_TIME, classes.muted)}
      />
      <div className={CONTENT}>
        <span className="sr-only">{view.label}</span>
        {view.details.length > 0 && (
          <div className="flex min-w-0 flex-wrap gap-x-2">
            <Details values={view.details} className={classes.muted} />
          </div>
        )}
        <Body view={view} locale={locale} onReadWhole={onReadWhole} look={look} />
      </div>
      <div className={BODY}>{notes}</div>
    </div>
  );
}

function Line({ step, view, locale, notes, onReadWhole, look }: ShapeProps) {
  const { classes, glyphs, CallHead } = look;
  const tone =
    step.status === 'ok' ? classes.ok : step.status === 'error' ? classes.err : classes.muted;
  return (
    <div className={cn(ROW, 'gap-y-1')}>
      <Glyph glyph={step.status === 'error' ? glyphs.failed : glyphs.step} className={tone} />
      <div className={cn('min-w-0 text-xs wrap-anywhere', classes.text)}>
        <StatusWords status={step.status} />
        <CallHead step={step} view={view} />
      </div>
      <StepTime occurredAt={step.occurredAt} locale={locale} className={cn(TIME, classes.muted)} />
      <div className={BODY}>
        <Body view={view} locale={locale} onReadWhole={onReadWhole} look={look} call />
        {notes}
      </div>
    </div>
  );
}

function Folded({ step, view, locale, notes, onReadWhole, look }: ShapeProps) {
  const { classes, glyphs } = look;
  return (
    <div className={cn(ROW, 'gap-y-1')}>
      <Glyph glyph={glyphs.step} className={classes.muted} />
      <div className="min-w-0 text-xs">
        {view.body.length === 0 ? (
          <span className={classes.muted}>{view.label}</span>
        ) : (
          <Fold label={view.label} className={classes.muted}>
            <Body view={view} locale={locale} onReadWhole={onReadWhole} look={look} />
          </Fold>
        )}
      </div>
      <StepTime occurredAt={step.occurredAt} locale={locale} className={cn(TIME, classes.muted)} />
      <div className={BODY}>
        {view.details.length > 0 && (
          <div className="flex min-w-0 flex-wrap gap-x-2 text-xs">
            <Details values={view.details} className={classes.muted} />
          </div>
        )}
        {notes}
      </div>
    </div>
  );
}

const SHAPES = { prompt: Prompt, reply: Reply, line: Line, folded: Folded } as const;

/** A step renderer that draws every step kind the way a terminal agent does. */
export function cliStep(look: CliLook): (props: StepProps) => ReactNode {
  return function CliStep(props: StepProps) {
    const view = viewOf(props.step);
    const Shape = SHAPES[view.shape];
    return <Shape {...props} view={view} look={look} />;
  };
}
