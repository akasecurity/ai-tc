'use client';
import type { TranscriptStep } from '@akasecurity/schema';
import { cn } from '@akasecurity/ui-kit';

import { CheckIcon, XIcon } from '../../../shared/icons.tsx';
import { Fold, StatusWords, StepBody, StepTime } from '../parts.tsx';
import { type StepView, viewOf } from '../step-view.ts';
import type { StepProps, TranscriptTheme } from './types.ts';

const TIME = 'ml-auto pl-2 text-label font-normal tabular-nums text-text-3';
const HEADING = 'mb-0.5 text-label font-medium text-text-3';
const QUIET = 'text-xs text-text-2';
const CODE =
  'rounded-md border border-border bg-surface-2 px-3 py-2 font-mono text-xs leading-relaxed text-text';
const PROSE = 'font-ui text-sm leading-relaxed text-text';

function StatusMark({ status }: { status: TranscriptStep['status'] }) {
  return (
    <span className="grid size-4 shrink-0 place-items-center">
      {status === 'ok' && (
        <>
          <CheckIcon aria-hidden focusable={false} className="size-3.5 text-ok-ink" />
          <StatusWords status={status} />
        </>
      )}
      {status === 'error' && (
        <>
          <XIcon aria-hidden focusable={false} className="size-3.5 text-sev-critical-ink" />
          <StatusWords status={status} />
        </>
      )}
      {status === 'unknown' && (
        <span aria-hidden className="size-1.5 rounded-full border border-text-3" />
      )}
    </span>
  );
}

function Details({ values }: { values: readonly string[] }) {
  return values.map((value, index) => (
    <span
      key={index}
      className="min-w-0 whitespace-pre-wrap font-mono text-xs text-text-2 wrap-anywhere"
    >
      {value}
    </span>
  ));
}

type ShapeProps = StepProps & { view: StepView };

function Prompt({ step, view, locale, notes, onReadWhole }: ShapeProps) {
  return (
    <div className="flex flex-col gap-2">
      <div className="flex w-full min-w-0 flex-col gap-1.5 rounded-lg border border-transparent bg-primary-tint px-3.5 py-3">
        <div className="flex flex-wrap items-baseline gap-x-2 text-xs font-semibold text-text">
          {view.label}
          <Details values={view.details} />
          <StepTime occurredAt={step.occurredAt} locale={locale} className={TIME} />
        </div>
        <StepBody
          body={view.body}
          locale={locale}
          onReadWhole={onReadWhole}
          textClass={cn(PROSE, 'font-medium')}
          headingClass={HEADING}
          foldClass={QUIET}
        />
      </div>
      {notes}
    </div>
  );
}

function Reply({ step, view, locale, notes, onReadWhole }: ShapeProps) {
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex flex-wrap items-baseline gap-x-2 text-xs font-medium text-text-2">
        {view.label}
        <Details values={view.details} />
        <StepTime occurredAt={step.occurredAt} locale={locale} className={TIME} />
      </div>
      <StepBody
        body={view.body}
        locale={locale}
        onReadWhole={onReadWhole}
        textClass={PROSE}
        headingClass={HEADING}
        foldClass={QUIET}
      />
      {notes}
    </div>
  );
}

function Line({ step, view, locale, notes, onReadWhole }: ShapeProps) {
  return (
    <div className="grid grid-cols-[16px_minmax(0,1fr)] gap-x-2 gap-y-1.5">
      <StatusMark status={step.status} />
      <div className="flex min-w-0 items-baseline gap-x-2">
        <div className="flex min-w-0 flex-wrap items-baseline gap-x-2">
          <span className="text-ui font-semibold text-text wrap-anywhere">{view.label}</span>
          <Details values={view.details} />
        </div>
        <StepTime occurredAt={step.occurredAt} locale={locale} className={TIME} />
      </div>
      <div className="col-start-2 flex min-w-0 flex-col gap-1.5 empty:hidden">
        <StepBody
          body={view.body}
          locale={locale}
          onReadWhole={onReadWhole}
          textClass={CODE}
          headingClass={HEADING}
          foldClass={QUIET}
        />
        {notes}
      </div>
    </div>
  );
}

function Folded({ step, view, locale, notes, onReadWhole }: ShapeProps) {
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex min-w-0 items-baseline gap-x-2">
        <div className="min-w-0 flex-1">
          {view.body.length === 0 ? (
            <span className={QUIET}>{view.label}</span>
          ) : (
            <Fold label={view.label} className={QUIET}>
              <StepBody
                body={view.body}
                locale={locale}
                onReadWhole={onReadWhole}
                textClass={CODE}
                headingClass={HEADING}
                foldClass={QUIET}
              />
            </Fold>
          )}
        </div>
        <StepTime occurredAt={step.occurredAt} locale={locale} className={TIME} />
      </div>
      {view.details.length > 0 && (
        <div className="flex min-w-0 flex-wrap gap-x-2">
          <Details values={view.details} />
        </div>
      )}
      {notes}
    </div>
  );
}

const SHAPES = { prompt: Prompt, reply: Reply, line: Line, folded: Folded } as const;

function Step(props: StepProps) {
  const view = viewOf(props.step);
  const Shape = SHAPES[view.shape];
  return <Shape {...props} view={view} />;
}

export const NEUTRAL: TranscriptTheme = {
  id: 'neutral',
  shell:
    'bg-surface px-5 py-4.5 font-ui text-ui text-text max-sm:px-3 [&>*]:mx-auto [&>*]:w-full [&>*]:max-w-3xl',
  turn: 'flex flex-col gap-3 pb-7',
  run: 'text-xs text-text-2',
  Step,
};
