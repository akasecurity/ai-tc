'use client';
import type { TranscriptTurn } from '@akasecurity/schema';
import { Button, cn, Skeleton } from '@akasecurity/ui-kit';
import { memo, type ReactNode, useId, useMemo, useState } from 'react';

import { formatNumber } from '../../lib/numberFormat.ts';
import { ArrowUpRightIcon, ShieldCheckIcon } from '../../shared/icons.tsx';
import type { BuildActivityLinkHref } from '../AuditTimelineView.tsx';
import { NoteLabel } from './AkaNote.tsx';
import { TEXT_BUTTON } from './parts.tsx';
import { summarise } from './summary.ts';

export interface SessionSidePanelProps {
  turns: readonly TranscriptTurn[];
  /** More turns exist than are loaded. */
  hasMore: boolean;
  /** How the transcript read stands. With no turns held, only `ready` is summarised. */
  state: 'loading' | 'ready' | 'error';
  onSelectStep: (stepId: string) => void;
  linkHref?: BuildActivityLinkHref | undefined;
  locale: string;
}

const PARTIAL = 'From the turns loaded so far';
const MAX_GROUPS = 20;
const HEADING = 'text-label font-semibold uppercase tracking-wider text-text-3';
const SUBHEADING = 'text-xs font-semibold text-text-2';

function Section({
  title,
  partial,
  children,
}: {
  title: string;
  partial: boolean;
  children: ReactNode;
}) {
  const headingId = useId();
  return (
    <section aria-labelledby={headingId} className="flex min-w-0 flex-col gap-2">
      <h3 id={headingId} className={HEADING}>
        {title}
      </h3>
      {partial && <p className="text-xs text-text-3">{PARTIAL}</p>}
      {children}
    </section>
  );
}

function StepButton({
  stepId,
  onSelectStep,
  className,
  children,
}: {
  stepId: string;
  onSelectStep: (stepId: string) => void;
  className?: string;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      className={cn(TEXT_BUTTON, 'min-w-0 wrap-anywhere', className)}
      onClick={() => {
        onSelectStep(stepId);
      }}
    >
      {children}
    </button>
  );
}

function Unread({ state }: { state: 'loading' | 'error' }) {
  return (
    <div className="flex min-w-0 flex-col gap-5 font-ui text-xs text-text-2">
      {['AKA', 'Work'].map((title) => (
        <Section key={title} title={title} partial={false}>
          {state === 'loading' ? (
            <div className="flex flex-col gap-1.5">
              <Skeleton className="h-4 w-full motion-reduce:animate-none" />
              <Skeleton className="h-4 w-2/3 motion-reduce:animate-none" />
            </div>
          ) : (
            <p className="text-text-3">Not read</p>
          )}
        </Section>
      ))}
    </div>
  );
}

/** What the loaded turns of a session hold: AKA's findings and the work done. */
export const SessionSidePanel = memo(function SessionSidePanel({
  turns,
  hasMore,
  state,
  onSelectStep,
  linkHref,
  locale,
}: SessionSidePanelProps) {
  const summary = useMemo(() => summarise(turns), [turns]);
  const [allGroups, setAllGroups] = useState(false);
  if (turns.length === 0 && state !== 'ready') return <Unread state={state} />;
  const { findings, exceptions, files, commits, tools } = summary;
  const shown = allGroups ? findings : findings.slice(0, MAX_GROUPS);
  const hidden = findings.length - shown.length;
  const noWork = files.length === 0 && commits.length === 0 && tools.length === 0;

  return (
    <div className="flex min-w-0 flex-col gap-5 font-ui text-xs text-text-2">
      <Section title="AKA" partial={hasMore}>
        {findings.length === 0 && exceptions.length === 0 ? (
          <p className="text-text-3">No findings in the loaded turns</p>
        ) : (
          <>
            {shown.length > 0 && (
              <ul className="flex flex-col gap-2">
                {shown.map(({ finding, stepId, count }) => {
                  const href = linkHref?.('detections', finding.findingId) ?? null;
                  return (
                    <li
                      key={`${stepId} ${finding.findingId}`}
                      className="flex flex-wrap items-center gap-x-2 gap-y-1"
                    >
                      <NoteLabel action={finding.action} />
                      <StepButton stepId={stepId} onSelectStep={onSelectStep}>
                        {finding.name}
                      </StepButton>
                      {count > 1 && (
                        <span className="tabular-nums text-text-2">{`×${formatNumber(count, locale)}`}</span>
                      )}
                      <span className="text-text-3">{`· ${finding.severity}`}</span>
                      {href !== null && (
                        <Button
                          asChild
                          variant="link"
                          tone="primary"
                          className="text-xs focus-visible:outline-hidden"
                        >
                          <a href={href}>
                            Open finding
                            <ArrowUpRightIcon aria-hidden focusable={false} />
                          </a>
                        </Button>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
            {hidden > 0 && (
              <div>
                <button
                  type="button"
                  className={TEXT_BUTTON}
                  onClick={() => {
                    setAllGroups(true);
                  }}
                >
                  {`and ${formatNumber(hidden, locale)} more`}
                </button>
              </div>
            )}
            {exceptions.length > 0 && (
              <ul className="flex flex-col gap-2">
                {exceptions.map(({ stepId, turn }) => (
                  <li key={`exception ${stepId}`} className="flex items-center gap-1.5">
                    <ShieldCheckIcon aria-hidden focusable={false} className="size-3 shrink-0" />
                    <StepButton stepId={stepId} onSelectStep={onSelectStep}>
                      {`An exception applied, turn ${formatNumber(turn, locale)}`}
                    </StepButton>
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </Section>

      <Section title="Work" partial={hasMore}>
        {noWork && <p className="text-text-3">No edits, commits or calls in the loaded turns</p>}
        {files.length > 0 && (
          <div className="flex flex-col gap-1">
            <h4 className={SUBHEADING}>{`Files edited · ${formatNumber(files.length, locale)}`}</h4>
            <ul className="flex flex-col gap-1">
              {files.map(({ path, stepId }) => (
                <li key={path} className="min-w-0">
                  <StepButton stepId={stepId} onSelectStep={onSelectStep} className="font-mono">
                    {path}
                  </StepButton>
                </li>
              ))}
            </ul>
          </div>
        )}
        {commits.length > 0 && (
          <div className="flex flex-col gap-1">
            <h4 className={SUBHEADING}>{`Commits · ${formatNumber(commits.length, locale)}`}</h4>
            <ul className="flex flex-col gap-1">
              {commits.map(({ text, stepId, turn }) => (
                <li key={stepId} className="min-w-0">
                  <StepButton stepId={stepId} onSelectStep={onSelectStep} className="font-mono">
                    {text ?? `Commit, turn ${formatNumber(turn, locale)}`}
                  </StepButton>
                </li>
              ))}
            </ul>
          </div>
        )}
        {tools.length > 0 && (
          <div className="flex flex-col gap-1">
            <h4 className={SUBHEADING}>Calls by tool</h4>
            <dl className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-3 gap-y-0.5">
              {tools.map(({ tool, count }) => (
                <div key={tool} className="contents">
                  <dt className="min-w-0 truncate font-mono" title={tool}>
                    {tool}
                  </dt>
                  <dd className="text-right tabular-nums">{formatNumber(count, locale)}</dd>
                </div>
              ))}
            </dl>
          </div>
        )}
      </Section>
    </div>
  );
});
