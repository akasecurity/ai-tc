'use client';
import { type CallHead, cliStep } from './cli.tsx';
import type { TranscriptTheme } from './types.ts';

const CallHeadOf: CallHead = ({ view }) => {
  if (view.verb === null) {
    return (
      <span className="inline-flex min-w-0 flex-wrap items-baseline gap-x-2">
        <span className="font-semibold">{view.label}</span>
        {view.details.map((value, index) => (
          <span key={index} className="min-w-0 whitespace-pre-wrap wrap-anywhere">
            {value}
          </span>
        ))}
      </span>
    );
  }
  return (
    <>
      <span className="font-semibold">{view.label}</span>
      {view.details.length > 0 && (
        <span className="whitespace-pre-wrap">{`(${view.details.join(', ')})`}</span>
      )}
    </>
  );
};

export const CLAUDE_CODE: TranscriptTheme = {
  id: 'claude-code',
  shell:
    'bg-src-claudecode-bg px-5 py-4.5 font-mono text-xs text-src-claudecode-text max-sm:px-3 [&>*]:mx-auto [&>*]:w-full [&>*]:max-w-3xl',
  turn: 'flex flex-col gap-2.5 pb-6',
  run: 'text-xs text-src-claudecode-muted',
  Step: cliStep({
    classes: {
      text: 'text-src-claudecode-text',
      muted: 'text-src-claudecode-muted',
      band: 'bg-src-claudecode-user',
      ok: 'text-src-claudecode-ok',
      err: 'text-src-claudecode-err',
      diff: {
        add: 'bg-src-claudecode-add text-src-claudecode-text',
        del: 'bg-src-claudecode-del text-src-claudecode-text',
        context: '',
        meta: 'text-src-claudecode-muted',
      },
    },
    glyphs: { prompt: '>', step: '⏺\uFE0E', failed: '✗', output: '⎿' },
    CallHead: CallHeadOf,
  }),
};
