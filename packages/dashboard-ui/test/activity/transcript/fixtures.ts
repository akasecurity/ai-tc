import type {
  TranscriptFinding,
  TranscriptPart,
  TranscriptStep,
  TranscriptTurn,
} from '@akasecurity/schema';

import { accessibleName } from '../../helpers/accessible-name.ts';

export const AT = '2026-07-05T08:00:00.000Z';

export function part(over: Partial<TranscriptPart> = {}): TranscriptPart {
  return {
    eventId: 'row-1',
    role: 'input',
    text: 'some text',
    absence: null,
    truncatedFrom: null,
    label: null,
    format: 'text',
    textIndex: 0,
    ...over,
  };
}

export function finding(over: Partial<TranscriptFinding> = {}): TranscriptFinding {
  return {
    findingId: 'finding-1',
    ruleId: 'rule-1',
    name: 'Email address',
    severity: 'medium',
    action: 'redact',
    ...over,
  };
}

export function step(over: Partial<TranscriptStep> = {}): TranscriptStep {
  const id = over.id ?? 'step-1';
  return {
    id,
    occurredAt: AT,
    kind: 'tool',
    tool: null,
    status: 'unknown',
    filePath: null,
    parts: [],
    findings: [],
    exceptionApplied: false,
    sourceEventIds: [id],
    ...over,
  };
}

export function turn(over: Partial<TranscriptTurn> = {}): TranscriptTurn {
  return {
    id: 'turn-1',
    startedAt: AT,
    endedAt: AT,
    opener: null,
    steps: [],
    findingCount: 0,
    continued: false,
    ...over,
  };
}

export function buttons(within: ParentNode): HTMLButtonElement[] {
  return [...within.querySelectorAll('button')];
}

export function buttonNamed(within: ParentNode, name: string): HTMLButtonElement {
  const found = buttons(within).find((b) => accessibleName(b) === name);
  if (found === undefined) {
    throw new Error(`no button "${name}" in: ${buttons(within).map(accessibleName).join(' | ')}`);
  }
  return found;
}

export function hasButton(within: ParentNode, name: string): boolean {
  return buttons(within).some((b) => accessibleName(b) === name);
}
