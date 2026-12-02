import type { TranscriptFinding, TranscriptStep, TranscriptTurn } from '@akasecurity/schema';

import { byStrength } from './model.ts';

export interface SessionSummary {
  /** One entry per finding on each step, strongest action first. */
  findings: { finding: TranscriptFinding; stepId: string }[];
  /** The steps an exception applied to, in order. */
  exceptions: string[];
  /** Each edited file once, with the first step that edited it. */
  files: { path: string; stepId: string }[];
  commits: { text: string; stepId: string }[];
  /** Calls per tool, most first, then in the order first seen. */
  tools: { tool: string; count: number }[];
}

function* stepsIn(turns: readonly TranscriptTurn[]): Generator<TranscriptStep> {
  for (const turn of turns) {
    if (turn.opener !== null) yield turn.opener;
    yield* turn.steps;
  }
}

function commitText(step: TranscriptStep): string {
  return step.parts
    .map((part) => part.text?.trim() ?? '')
    .filter((text) => text !== '')
    .join(' · ');
}

/** What the given turns hold: findings, exceptions, edited files, commits and calls. */
export function summarise(turns: readonly TranscriptTurn[]): SessionSummary {
  const findings: SessionSummary['findings'] = [];
  const exceptions: string[] = [];
  const files: SessionSummary['files'] = [];
  const commits: SessionSummary['commits'] = [];
  const counts = new Map<string, number>();
  const seenFiles = new Set<string>();

  for (const step of stepsIn(turns)) {
    for (const finding of step.findings) findings.push({ finding, stepId: step.id });
    if (step.exceptionApplied) exceptions.push(step.id);
    if (step.kind === 'edit' && step.filePath !== null && !seenFiles.has(step.filePath)) {
      seenFiles.add(step.filePath);
      files.push({ path: step.filePath, stepId: step.id });
    }
    if (step.kind === 'commit') {
      const text = commitText(step);
      if (text !== '') commits.push({ text, stepId: step.id });
    }
    const { tool } = step;
    if ((step.kind === 'tool' || step.kind === 'edit') && tool !== null) {
      counts.set(tool, (counts.get(tool) ?? 0) + 1);
    }
  }

  findings.sort((a, b) => byStrength(a.finding, b.finding));
  const tools = [...counts]
    .map(([tool, count]) => ({ tool, count }))
    .sort((a, b) => b.count - a.count);
  return { findings, exceptions, files, commits, tools };
}
