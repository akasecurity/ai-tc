import { SOURCE_TOOL, type SourceTool } from '../zod/harness-map.ts';

export interface PromptOrigin {
  origin: 'user' | 'context' | 'subagent_report';
  /** The injected blocks the text begins with, or null when there are none. */
  contextText: string | null;
  /** What follows the context: the person's text, or the agent message itself. */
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
  if (sourceTool !== SOURCE_TOOL.ClaudeCode) {
    return { origin: 'user', contextText: null, typedText: text };
  }

  const start = skipSpace(text, 0);
  let contextEnd = start;
  let next = start;
  for (let end = reminderEnd(text, next); end !== -1; end = reminderEnd(text, next)) {
    contextEnd = end;
    next = skipSpace(text, end);
  }
  const contextText = contextEnd === start ? null : text.slice(start, contextEnd);
  const rest = contextText === null ? text : text.slice(next);
  if (text.startsWith(AGENT_MESSAGE, next)) {
    return { origin: 'subagent_report', contextText, typedText: rest };
  }
  return {
    origin: contextText !== null && rest === '' ? 'context' : 'user',
    contextText,
    typedText: rest,
  };
}
