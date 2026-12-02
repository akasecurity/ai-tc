import type { TranscriptPart, TranscriptStep } from '@akasecurity/schema';

/** How much of a step a theme draws: a band, a reply, a one-line call, or a fold. */
export type StepShape = 'prompt' | 'reply' | 'line' | 'folded';

export interface StepBodyPart {
  key: string;
  part: TranscriptPart;
  heading: string | null;
  /** The part starts folded under this label. */
  foldLabel: string | null;
}

/** What a call did, in the one word a terminal agent heads it with. */
export type StepVerb = 'Explored' | 'Ran' | 'Edited';

export interface StepView {
  shape: StepShape;
  label: string;
  verb: StepVerb | null;
  /** Short values drawn beside the label. */
  details: string[];
  body: StepBodyPart[];
}

const CONTEXT_LABEL = 'Context added by the tool';

const EXPLORING_TOOLS = new Set([
  'read',
  'read_file',
  'view',
  'grep',
  'glob',
  'ls',
  'list_dir',
  'list_files',
  'search',
  'search_files',
  'find',
]);

/** Whether a tool, by its name, reads or searches files rather than changing anything. */
export function explores(tool: string): boolean {
  return EXPLORING_TOOLS.has(tool.toLowerCase());
}

function verbOf(step: TranscriptStep): StepVerb | null {
  if (step.kind === 'edit') return 'Edited';
  if (step.kind !== 'tool') return null;
  return step.tool !== null && explores(step.tool) ? 'Explored' : 'Ran';
}
const INLINE_MAX = 500;

/** Whether a part has anything to draw: text, or a stated reason for its absence. */
export function drawsPart(part: TranscriptPart): boolean {
  if (part.text !== null) return part.truncatedFrom !== null || part.text.trim() !== '';
  return part.absence === 'expired' || part.absence === 'not_held';
}

function inlineText(part: TranscriptPart): string | null {
  const { text } = part;
  if (text === null || text.trim() === '') return null;
  if (part.truncatedFrom !== null || text.length > INLINE_MAX || text.includes('\n')) return null;
  return text;
}

function shapeOf(step: TranscriptStep): { shape: StepShape; label: string } {
  switch (step.kind) {
    case 'user':
      return { shape: 'prompt', label: 'Prompt' };
    case 'assistant':
      return { shape: 'reply', label: 'Reply' };
    case 'tool':
      return { shape: 'line', label: step.tool ?? 'Tool call' };
    case 'edit':
      return { shape: 'line', label: step.tool ?? 'Edit' };
    case 'commit':
      return { shape: 'line', label: 'Commit' };
    case 'refusal':
      return { shape: 'line', label: 'Model refused' };
    case 'context':
      return { shape: 'folded', label: CONTEXT_LABEL };
    case 'subagent_report':
      return { shape: 'folded', label: 'Subagent report' };
    default:
      return { shape: 'folded', label: 'Recorded text' };
  }
}

function isEditText(part: TranscriptPart): boolean {
  return (
    part.role === 'input' &&
    part.text !== null &&
    drawsPart(part) &&
    part.label === null &&
    part.format !== 'patch'
  );
}

function headingOf(step: TranscriptStep, part: TranscriptPart): string | null {
  if (step.kind !== 'tool' && step.kind !== 'edit') return null;
  if (part.role === 'output') return 'Output';
  if (step.kind === 'tool') return 'Input';
  if (!isEditText(part)) return null;
  return step.parts.filter(isEditText).length === 1 ? 'New text' : 'Recorded text';
}

/** One step as the pieces every theme draws, in recorded order. */
export function viewOf(step: TranscriptStep): StepView {
  const { shape, label } = shapeOf(step);
  const details: string[] = [];
  const addDetail = (value: string): void => {
    if (value !== label && !details.includes(value)) details.push(value);
  };
  if (step.tool !== null) addDetail(step.tool);

  const isRecord = step.kind === 'commit' || step.kind === 'refusal';
  const body: StepBodyPart[] = [];
  step.parts.forEach((part, index) => {
    if (!drawsPart(part)) return;
    const inline =
      shape === 'line' && (isRecord || part.label === 'target') ? inlineText(part) : null;
    if (inline !== null) {
      addDetail(inline);
      return;
    }
    const folds = shape !== 'folded' && part.role === 'input' && part.label === 'context';
    body.push({
      key: `${part.role} ${part.eventId} ${String(index)}`,
      part,
      heading: folds ? null : headingOf(step, part),
      foldLabel: folds ? CONTEXT_LABEL : null,
    });
  });
  if (step.filePath !== null) addDetail(step.filePath);
  return { shape, label, verb: verbOf(step), details, body };
}
