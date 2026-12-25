import type { HandoffSession, HandoffTodo } from '@akasecurity/schema';
import { SOURCE_TOOL } from '@akasecurity/schema';

import { isRecord, jsonLines, nonEmptyString } from './session.ts';

// The input field that names the file each of Claude Code's writing tools changes.
const WRITE_TOOL_PATH_FIELD: Readonly<Record<string, string>> = {
  Write: 'file_path',
  Edit: 'file_path',
  MultiEdit: 'file_path',
  NotebookEdit: 'notebook_path',
};

// A user record the host wrote for a slash command or its output, not the user's own words.
const HOST_WRITTEN_PROMPT = /^<(?:command-|local-command-)/;

const REMINDER_OPEN = '<system-reminder>';
const REMINDER_CLOSE = '</system-reminder>';

// `text` without the reminder blocks the host adds to a prompt. An opening tag
// with no closing tag is left as it is.
function withoutReminders(text: string): string {
  let out = '';
  let from = 0;
  for (;;) {
    const open = text.indexOf(REMINDER_OPEN, from);
    const close = open === -1 ? -1 : text.indexOf(REMINDER_CLOSE, open);
    if (close === -1) return out + text.slice(from);
    out += text.slice(from, open);
    from = close + REMINDER_CLOSE.length;
  }
}

function blocksOf(content: unknown): Record<string, unknown>[] {
  return Array.isArray(content) ? content.filter(isRecord) : [];
}

function textOf(content: unknown): string {
  if (typeof content === 'string') return content;
  return blocksOf(content)
    .filter((block) => block.type === 'text' && typeof block.text === 'string')
    .map((block) => block.text as string)
    .join('\n');
}

function todosOf(input: unknown): HandoffTodo[] | undefined {
  if (!isRecord(input) || !Array.isArray(input.todos)) return undefined;
  const todos: HandoffTodo[] = [];
  for (const todo of input.todos) {
    if (!isRecord(todo)) continue;
    const text = nonEmptyString(todo.content);
    if (text === undefined) continue;
    todos.push({ text, status: nonEmptyString(todo.status) ?? 'pending' });
  }
  return todos;
}

/**
 * Reads one Claude Code transcript (the newline-delimited JSON of a session
 * file) into a handoff session. Subagent turns and records the host injected
 * are left out. Returns `undefined` when no record names a session.
 */
export function claudeHandoffSession(jsonl: string): HandoffSession | undefined {
  let sessionId: string | undefined;
  let cwd: string | undefined;
  const prompts: string[] = [];
  const replies: string[] = [];
  const filesChanged = new Set<string>();
  let todos: HandoffTodo[] = [];

  for (const record of jsonLines(jsonl)) {
    if (record.type !== 'user' && record.type !== 'assistant') continue;
    if (record.isSidechain === true || record.isMeta === true) continue;
    if (record.isCompactSummary === true) continue;
    const message = record.message;
    if (!isRecord(message)) continue;
    sessionId ??= nonEmptyString(record.sessionId);
    cwd = nonEmptyString(record.cwd) ?? cwd;

    if (record.type === 'user') {
      const prompt = withoutReminders(textOf(message.content)).trim();
      if (prompt !== '' && !HOST_WRITTEN_PROMPT.test(prompt)) prompts.push(prompt);
      continue;
    }
    const text = textOf(message.content).trim();
    if (text !== '') replies.push(text);
    for (const block of blocksOf(message.content)) {
      if (block.type !== 'tool_use' || typeof block.name !== 'string') continue;
      if (block.name === 'TodoWrite') {
        todos = todosOf(block.input) ?? todos;
        continue;
      }
      const field = Object.hasOwn(WRITE_TOOL_PATH_FIELD, block.name)
        ? WRITE_TOOL_PATH_FIELD[block.name]
        : undefined;
      if (field === undefined || !isRecord(block.input)) continue;
      const path = nonEmptyString(block.input[field]);
      if (path !== undefined) filesChanged.add(path);
    }
  }

  if (sessionId === undefined) return undefined;
  return {
    source: SOURCE_TOOL.ClaudeCode,
    sessionId,
    cwd,
    prompts,
    replies,
    filesChanged: [...filesChanged],
    todos,
  };
}
