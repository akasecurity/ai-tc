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

// Where a held step sits: its turn's index, and its place in that turn's steps,
// or -1 for the turn's opener.
interface Place {
  turn: number;
  at: number;
}

/**
 * Adds the next page's turns to those already held. A turn cut at a page edge is
 * rejoined, and a step read twice keeps one place, holding its newest copy. A
 * step whose rows include a held step's id takes that step's place, and a turn
 * without a prompt of its own joins the held turn its steps paired into. A new turn
 * read after a held one is placed after it, and one read before any held one
 * goes before the first held turn read after it. Each step is looked up once by id.
 */
export function appendTurns(
  held: readonly TranscriptTurn[],
  next: readonly TranscriptTurn[],
): TranscriptTurn[] {
  const out: TranscriptTurn[] = [...held];
  const copied = new Set<number>();
  const turnAt = new Map<string, number>();
  const placeOf = new Map<string, Place>();
  const dropped = new Set<string>();
  const insertAfter = new Map<number, TranscriptTurn[]>();
  const insertBefore = new Map<number, TranscriptTurn[]>();
  let lead: TranscriptTurn[] = [];

  const index = (turn: TranscriptTurn, at: number): void => {
    turnAt.set(turn.id, at);
    if (turn.opener !== null) placeOf.set(turn.opener.id, { turn: at, at: -1 });
    turn.steps.forEach((step, i) => placeOf.set(step.id, { turn: at, at: i }));
  };
  held.forEach(index);

  const copyOf = (at: number): TranscriptTurn => {
    const turn = out[at];
    if (turn === undefined) throw new RangeError(`no turn at ${String(at)}`);
    if (copied.has(at)) return turn;
    const copy = { ...turn, steps: [...turn.steps] };
    out[at] = copy;
    copied.add(at);
    return copy;
  };

  // The turn the step was put in, or -1 when no held step has its id or rows.
  const replaceHeld = (step: TranscriptStep): number => {
    let place: Place | undefined;
    for (const id of [step.id, ...step.sourceEventIds]) {
      const found = placeOf.get(id);
      if (found === undefined) continue;
      if (place === undefined) {
        place = found;
        continue;
      }
      if (found.turn === place.turn && found.at === place.at) continue;
      copyOf(found.turn);
      dropped.add(id);
      placeOf.delete(id);
    }
    if (place === undefined) return -1;
    const turn = copyOf(place.turn);
    const replaced = place.at < 0 ? turn.opener : turn.steps[place.at];
    if (replaced !== undefined && replaced !== null && replaced.id !== step.id) {
      placeOf.delete(replaced.id);
    }
    if (place.at < 0) turn.opener = step;
    else turn.steps[place.at] = step;
    placeOf.set(step.id, place);
    return place.turn;
  };

  let before = -1;
  next.forEach((incoming, i) => {
    const isLast = i === next.length - 1;
    let matched = -1;
    const note = (at: number): void => {
      if (at >= 0 && matched < 0) matched = at;
    };
    let opener = incoming.opener;
    if (opener !== null) {
      const at = replaceHeld(opener);
      note(at);
      if (at >= 0) opener = null;
    }
    const steps: TranscriptStep[] = [];
    const seen = new Set<string>();
    for (const step of incoming.steps) {
      if (seen.has(step.id)) continue;
      seen.add(step.id);
      const at = replaceHeld(step);
      note(at);
      if (at < 0) steps.push(step);
    }

    const sameId = turnAt.get(incoming.id) ?? -1;
    const lastAt = out.length - 1;
    const last = out[lastAt];
    const rejoins =
      last !== undefined && last.continued && incoming.continued && incoming.opener === null;
    // A turn that brings a prompt of its own is a new turn, whatever its steps pair with.
    const folds = matched >= 0 && opener === null;
    const target = sameId >= 0 ? sameId : folds ? matched : rejoins ? lastAt : -1;
    const base = target >= 0 ? out[target] : undefined;

    if (base === undefined) {
      if (opener === null && steps.length === 0) return;
      const added = recount({ ...incoming, opener, steps, continued: incoming.continued });
      if (before >= 0 && before < lastAt) {
        const list = insertAfter.get(before) ?? [];
        list.push(added);
        insertAfter.set(before, list);
        return;
      }
      if (before < 0 && held.length > 0) {
        lead.push(added);
        return;
      }
      out.push(added);
      index(added, out.length - 1);
      before = out.length - 1;
      return;
    }

    if (lead.length > 0) {
      insertBefore.set(target, lead);
      lead = [];
    }
    const turn = copyOf(target);
    const from = turn.steps.length;
    turn.steps.push(...steps);
    steps.forEach((step, k) => placeOf.set(step.id, { turn: target, at: from + k }));
    if (turn.opener === null && opener !== null) {
      turn.opener = opener;
      placeOf.set(opener.id, { turn: target, at: -1 });
    }
    turn.startedAt = earlier(base.startedAt, incoming.startedAt);
    turn.endedAt = later(base.endedAt, incoming.endedAt);
    turn.continued = sameId >= 0 || isLast ? incoming.continued : false;
    before = target;
  });

  // A copied turn left with no prompt and no steps is dropped.
  const settle = (turn: TranscriptTurn, at: number): TranscriptTurn[] => {
    if (!copied.has(at)) return [turn];
    if (dropped.size === 0) return [recount(turn)];
    const opener = turn.opener !== null && dropped.has(turn.opener.id) ? null : turn.opener;
    const steps = turn.steps.filter((s) => !dropped.has(s.id));
    return opener === null && steps.length === 0 ? [] : [recount({ ...turn, opener, steps })];
  };
  return [
    ...out.flatMap((turn, at) => [
      ...(insertBefore.get(at) ?? []),
      ...settle(turn, at),
      ...(insertAfter.get(at) ?? []),
    ]),
    ...lead,
  ];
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
