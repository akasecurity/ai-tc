import { SOURCE_TOOL, type SourceTool } from '../zod/harness-map.ts';

export interface PromptOrigin {
  origin: 'user' | 'context' | 'subagent_report';
  /** The text nobody typed, or null when there is none. */
  contextText: string | null;
  typedText: string;
}

const REMINDER_OPEN = '<system-reminder>';
const AGENT_MESSAGE = '<agent-message ';

function skipSpace(text: string, from: number): number {
  const nonSpace = /\S/g;
  nonSpace.lastIndex = from;
  return nonSpace.exec(text)?.index ?? text.length;
}

/**
 * The end of the reminder block that opens at `from`, or -1 when none opens
 * there or it never closes.
 */
function reminderEnd(text: string, from: number): number {
  if (!text.startsWith(REMINDER_OPEN, from)) return -1;
  const tag = /<\/?system-reminder>/g;
  tag.lastIndex = from;
  let depth = 0;
  for (let match = tag.exec(text); match !== null; match = tag.exec(text)) {
    depth += match[0] === REMINDER_OPEN ? 1 : -1;
    if (depth === 0) return tag.lastIndex;
  }
  return -1;
}

/**
 * Who a stored prompt is from, read from the marker its text begins with. A
 * block that never closes counts as typed, so no typed text is folded away.
 */
export function promptOrigin(text: string, sourceTool: SourceTool | null): PromptOrigin {
  const typed: PromptOrigin = { origin: 'user', contextText: null, typedText: text };
  if (sourceTool !== SOURCE_TOOL.ClaudeCode) return typed;

  const start = skipSpace(text, 0);
  if (text.startsWith(AGENT_MESSAGE, start)) {
    return { origin: 'subagent_report', contextText: text, typedText: '' };
  }

  let contextEnd = start;
  let next = start;
  for (let end = reminderEnd(text, next); end !== -1; end = reminderEnd(text, next)) {
    contextEnd = end;
    next = skipSpace(text, end);
  }
  if (contextEnd === start) return typed;
  const contextText = text.slice(start, contextEnd);
  return next === text.length
    ? { origin: 'context', contextText, typedText: '' }
    : { origin: 'user', contextText, typedText: text.slice(next) };
}
