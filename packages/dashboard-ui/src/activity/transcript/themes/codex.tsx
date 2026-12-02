'use client';
import { explores } from '../step-view.ts';
import { type CallHead, cliStep } from './cli.tsx';
import type { TranscriptTheme } from './types.ts';

const CallHeadOf: CallHead = ({ step, view }) => {
  const { verb } = view;
  return (
    <span className="inline-flex min-w-0 flex-wrap items-baseline gap-x-2">
      <span className="font-semibold">{verb ?? view.label}</span>
      {verb !== null && step.tool !== null && (
        <span className="text-src-codex-muted">{view.label}</span>
      )}
      {view.details.map((value, index) => (
        <span key={index} className="min-w-0 whitespace-pre-wrap wrap-anywhere">
          {value}
        </span>
      ))}
    </span>
  );
};

function RunHead({ tool }: { tool: string }) {
  return (
    <span aria-hidden className="shrink-0 select-none text-xs text-src-codex-text">
      <span className="text-src-codex-muted">•</span>{' '}
      <span className="font-semibold">{explores(tool) ? 'Explored' : 'Ran'}</span>
    </span>
  );
}

export const CODEX: TranscriptTheme = {
  id: 'codex',
  shell:
    'bg-src-codex-bg px-5 py-4.5 font-mono text-xs text-src-codex-text max-sm:px-3 [&>*]:mx-auto [&>*]:w-full [&>*]:max-w-3xl',
  turn: 'flex flex-col gap-2.5 pb-6',
  run: 'text-xs text-src-codex-muted',
  RunHead,
  Step: cliStep({
    classes: {
      text: 'text-src-codex-text',
      muted: 'text-src-codex-muted',
      band: 'bg-src-codex-user',
      ok: 'text-src-codex-ok',
      err: 'text-src-codex-err',
      diff: {
        add: 'bg-src-codex-add text-src-codex-text',
        del: 'bg-src-codex-del text-src-codex-text',
        context: '',
        meta: 'text-src-codex-muted',
      },
    },
    glyphs: { prompt: '›', step: '•', failed: '✗', output: '└' },
    CallHead: CallHeadOf,
  }),
};
