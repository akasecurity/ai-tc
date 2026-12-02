import type {
  ActionTaken,
  Harness,
  Severity,
  TranscriptFinding,
  TranscriptStep,
  TranscriptTurn,
} from '@akasecurity/schema';

const stepsOf = (turn: TranscriptTurn): TranscriptStep[] =>
  turn.opener === null ? turn.steps : [turn.opener, ...turn.steps];

const later = (a: string, b: string): string => (Date.parse(b) > Date.parse(a) ? b : a);
const earlier = (a: string, b: string): string => (Date.parse(b) < Date.parse(a) ? b : a);

function recount(turn: TranscriptTurn): TranscriptTurn {
  const findingCount = stepsOf(turn).reduce((n, s) => n + s.findings.length, 0);
  return { ...turn, findingCount };
}

/**
 * Adds the next page's turns to those already held. A turn cut at a page edge is
 * rejoined, and a step read twice keeps one place, holding its newest copy.
 */
export function appendTurns(
  held: readonly TranscriptTurn[],
  next: readonly TranscriptTurn[],
): TranscriptTurn[] {
  const out: TranscriptTurn[] = [...held];
  const copied = new Set<number>();
  const copyOf = (index: number, turn: TranscriptTurn): TranscriptTurn => {
    if (copied.has(index)) return turn;
    const copy = { ...turn, steps: [...turn.steps] };
    out[index] = copy;
    copied.add(index);
    return copy;
  };

  const replaceHeld = (step: TranscriptStep): boolean => {
    for (const [index, turn] of out.entries()) {
      if (turn.opener?.id === step.id) {
        copyOf(index, turn).opener = step;
        return true;
      }
      const at = turn.steps.findIndex((s) => s.id === step.id);
      if (at >= 0) {
        copyOf(index, turn).steps[at] = step;
        return true;
      }
    }
    return false;
  };

  next.forEach((incoming, index) => {
    const isLast = index === next.length - 1;
    const opener =
      incoming.opener !== null && replaceHeld(incoming.opener) ? null : incoming.opener;
    const steps: TranscriptStep[] = [];
    const seen = new Set<string>();
    for (const step of incoming.steps) {
      if (seen.has(step.id)) continue;
      seen.add(step.id);
      if (!replaceHeld(step)) steps.push(step);
    }

    const sameId = out.findIndex((t) => t.id === incoming.id);
    const last = out[out.length - 1];
    const rejoins =
      sameId < 0 &&
      last !== undefined &&
      last.continued &&
      incoming.continued &&
      incoming.opener === null;
    const target = sameId >= 0 ? sameId : rejoins ? out.length - 1 : -1;
    const base = target >= 0 ? out[target] : undefined;

    if (base === undefined) {
      if (opener === null && steps.length === 0) return;
      out.push(recount({ ...incoming, opener, steps, continued: incoming.continued }));
      return;
    }

    const known = new Set(base.steps.map((s) => s.id));
    const added = steps.filter((s) => !known.has(s.id));
    out[target] = recount({
      ...base,
      opener: base.opener ?? opener,
      steps: [...base.steps, ...added],
      startedAt: earlier(base.startedAt, incoming.startedAt),
      endedAt: later(base.endedAt, incoming.endedAt),
      continued: sameId >= 0 || isLast ? incoming.continued : false,
    });
  });

  return out.map((turn, index) => (copied.has(index) ? recount(turn) : turn));
}

export type StepGroup =
  { kind: 'step'; step: TranscriptStep } | { kind: 'run'; tool: string; steps: TranscriptStep[] };

const MIN_RUN = 3;

function plainCall(step: TranscriptStep): boolean {
  return (
    step.kind === 'tool' &&
    step.tool !== null &&
    step.status !== 'error' &&
    step.findings.length === 0 &&
    !step.exceptionApplied &&
    !step.parts.some((p) => p.role === 'output' && p.text !== null && p.text !== '')
  );
}

/** Folds three or more consecutive plain calls of one tool into a run. */
export function groupSteps(steps: readonly TranscriptStep[]): StepGroup[] {
  const groups: StepGroup[] = [];
  let i = 0;
  while (i < steps.length) {
    const first = steps[i];
    if (first === undefined) break;
    let end = i + 1;
    if (plainCall(first)) {
      while (end < steps.length) {
        const candidate = steps[end];
        if (candidate === undefined || !plainCall(candidate) || candidate.tool !== first.tool)
          break;
        end += 1;
      }
    }
    if (plainCall(first) && first.tool !== null && end - i >= MIN_RUN) {
      groups.push({ kind: 'run', tool: first.tool, steps: steps.slice(i, end) });
    } else {
      end = i + 1;
      groups.push({ kind: 'step', step: first });
    }
    i = end;
  }
  return groups;
}

export interface DiffLine {
  kind: 'add' | 'del' | 'context' | 'meta';
  text: string;
}

export function diffLines(patch: string): DiffLine[] {
  const lines = patch.split('\n');
  const bare = (line: string | undefined): string => (line ?? '').replace(/\r$/, '');
  let inHunk = false;
  let addingFile = false;
  let patchSection = false;
  const out: DiffLine[] = [];
  lines.forEach((line, i) => {
    const text = bare(line);
    if (text.startsWith('***')) {
      const continues = text.startsWith('*** Update File') || text.startsWith('*** Move to');
      inHunk = continues;
      patchSection = continues;
      addingFile = text.startsWith('*** Add File');
      out.push({ kind: 'meta', text: line });
      return;
    }
    if (text.startsWith('@@')) {
      inHunk = true;
      out.push({ kind: 'meta', text: line });
      return;
    }
    const startsFile =
      inHunk &&
      !patchSection &&
      text.startsWith('--- ') &&
      bare(lines[i + 1]).startsWith('+++ ') &&
      bare(lines[i + 2]).startsWith('@@');
    const closesPair =
      inHunk &&
      !patchSection &&
      text.startsWith('+++ ') &&
      bare(lines[i - 1]).startsWith('--- ') &&
      bare(lines[i + 1]).startsWith('@@');
    if (startsFile || closesPair) {
      out.push({ kind: 'meta', text: line });
      return;
    }
    if (!inHunk && !addingFile && (text.startsWith('---') || text.startsWith('+++'))) {
      out.push({ kind: 'meta', text: line });
      return;
    }
    if (text.startsWith('+')) out.push({ kind: 'add', text: line.slice(1) });
    else if (text.startsWith('-')) out.push({ kind: 'del', text: line.slice(1) });
    else out.push({ kind: 'context', text: line });
  });
  return out;
}

export type NoteTone = 'blocked' | 'masked' | 'warned' | 'logged' | 'allowed';

const NOTES: Record<ActionTaken, { tone: NoteTone; label: string }> = {
  block: { tone: 'blocked', label: 'Blocked' },
  redact: { tone: 'masked', label: 'Masked' },
  warn: { tone: 'warned', label: 'Warned' },
  log: { tone: 'logged', label: 'Logged' },
  allow: { tone: 'allowed', label: 'Allowed' },
};

// Strongest first.
const ACTION_ORDER: readonly ActionTaken[] = ['block', 'redact', 'warn', 'log', 'allow'];
const SEVERITY_ORDER: readonly Severity[] = ['critical', 'high', 'medium', 'low'];

function rank<T>(order: readonly T[], value: T): number {
  const at = order.indexOf(value);
  return at < 0 ? order.length : at;
}

/** Orders findings by action, strongest first, then by severity. */
export function byStrength(a: TranscriptFinding, b: TranscriptFinding): number {
  return (
    rank(ACTION_ORDER, a.action) - rank(ACTION_ORDER, b.action) ||
    rank(SEVERITY_ORDER, a.severity) - rank(SEVERITY_ORDER, b.severity)
  );
}

export function noteOf(action: ActionTaken): { tone: NoteTone; label: string } {
  return NOTES[action];
}

const MARKED = 'A value AKA found is marked where it first appeared.';

const CAPTURE: Partial<Record<Harness, string>> = {
  claudecode:
    'Tool input and output are kept only where AKA found something, unless your organization forwards output. File edits are kept whole. Replies are kept only where AKA found something.',
  codex:
    'Tool input and output are kept only where AKA found something, unless your organization forwards output. File edits are kept whole. Replies are kept only where AKA found something.',
  cursor:
    'Tool calls and their output are kept only where AKA found something. File edits are kept whole. Replies are not recorded.',
  copilot:
    'Tool calls and their output are kept only where AKA found something. File edits are kept whole. Replies are not recorded.',
  antigravity:
    'Prompts and replies are read from its own log afterwards and kept only where AKA found something. File edits are kept whole. Tool output is not recorded.',
  claudeai: 'Replies are kept according to your web chat setting.',
  chatgpt: 'Replies are kept according to your web chat setting.',
};

const OTHER = 'This source records part of each session.';

export function captureNote(harness: Harness): string {
  return `${CAPTURE[harness] ?? OTHER} ${MARKED}`;
}
