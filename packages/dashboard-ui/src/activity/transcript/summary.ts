import type {
  TranscriptFinding,
  TranscriptPart,
  TranscriptStep,
  TranscriptTurn,
} from '@akasecurity/schema';

import { byStrength } from './model.ts';

export interface SessionSummary {
  /**
   * Findings grouped by rule name, action and severity, each with its first
   * finding and step: strongest action first, then severity, then first seen.
   */
  findings: { finding: TranscriptFinding; stepId: string; count: number }[];
  /** The steps an exception applied to, in order, with their turn's number from 1. */
  exceptions: { stepId: string; turn: number }[];
  /** Each edited file once, with the first step that edited it. */
  files: { path: string; stepId: string }[];
  /** Each commit by its recorded text, null where none was recorded, with its turn's number. */
  commits: { text: string | null; stepId: string; turn: number }[];
  /** Calls per tool, most first, then in the order first seen. */
  tools: { tool: string; count: number }[];
}

function* stepsIn(turns: readonly TranscriptTurn[]): Generator<[TranscriptStep, number]> {
  for (const [index, turn] of turns.entries()) {
    if (turn.opener !== null) yield [turn.opener, index + 1];
    for (const step of turn.steps) yield [step, index + 1];
  }
}

const HASH = /^[0-9a-f]{10,}$/i;
const SHORT_HASH = 9;

function partText(part: TranscriptPart): string {
  const text = part.text?.trim() ?? '';
  if (text === '') return '';
  if (HASH.test(text)) return text.slice(0, SHORT_HASH);
  return part.truncatedFrom === null ? text : `${text}…`;
}

function commitText(step: TranscriptStep): string | null {
  const text = step.parts
    .map(partText)
    .filter((part) => part !== '')
    .join(' · ');
  return text === '' ? null : text;
}

/** What the given turns hold: findings, exceptions, edited files, commits and calls. */
export function summarise(turns: readonly TranscriptTurn[]): SessionSummary {
  const findings: SessionSummary['findings'] = [];
  const exceptions: SessionSummary['exceptions'] = [];
  const files: SessionSummary['files'] = [];
  const commits: SessionSummary['commits'] = [];
  const counts = new Map<string, number>();
  const groups = new Map<string, SessionSummary['findings'][number]>();
  const seenFiles = new Set<string>();

  for (const [step, turn] of stepsIn(turns)) {
    for (const finding of step.findings) {
      const key = JSON.stringify([finding.name, finding.action, finding.severity]);
      const group = groups.get(key);
      if (group === undefined) {
        const created = { finding, stepId: step.id, count: 1 };
        groups.set(key, created);
        findings.push(created);
      } else {
        group.count += 1;
      }
    }
    if (step.exceptionApplied) exceptions.push({ stepId: step.id, turn });
    if (step.kind === 'edit' && step.filePath !== null && !seenFiles.has(step.filePath)) {
      seenFiles.add(step.filePath);
      files.push({ path: step.filePath, stepId: step.id });
    }
    if (step.kind === 'commit') commits.push({ text: commitText(step), stepId: step.id, turn });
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
