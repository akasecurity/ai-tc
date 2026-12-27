import type { HandoffSession, HandoffTodo } from '@akasecurity/schema';
import { SOURCE_TOOL } from '@akasecurity/schema';

import { isRecord, jsonLines, nonEmptyString } from './session.ts';

// A user message Codex wrote itself to describe the environment or carry
// instructions, not the user's own words.
const HOST_WRITTEN_PROMPT = /^<(?:environment_context|user_instructions)>/;

function textOf(content: unknown): string {
  if (!Array.isArray(content)) return '';
  return content
    .filter(isRecord)
    .filter((block) => block.type === 'input_text' || block.type === 'output_text')
    .map((block) => nonEmptyString(block.text) ?? '')
    .join('\n');
}

// The plan an `update_plan` call carries, whose `arguments` is a JSON string.
function planOf(args: unknown): HandoffTodo[] | undefined {
  if (typeof args !== 'string') return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(args);
  } catch {
    return undefined;
  }
  if (!isRecord(parsed) || !Array.isArray(parsed.plan)) return undefined;
  const todos: HandoffTodo[] = [];
  for (const item of parsed.plan) {
    if (!isRecord(item)) continue;
    const text = nonEmptyString(item.step);
    if (text === undefined) continue;
    todos.push({ text, status: nonEmptyString(item.status) ?? 'pending' });
  }
  return todos;
}

/**
 * Reads one Codex rollout file (newline-delimited `{ timestamp, type, payload }`
 * lines) into a handoff session. Returns `undefined` when the file has no
 * `session_meta` header naming a session.
 */
export function codexHandoffSession(jsonl: string): HandoffSession | undefined {
  let sessionId: string | undefined;
  let cwd: string | undefined;
  const prompts: string[] = [];
  const replies: string[] = [];
  const filesChanged = new Set<string>();
  // The files of each patch that has begun and not yet ended, by its call id.
  const begun = new Map<string, string[]>();
  let todos: HandoffTodo[] = [];

  for (const record of jsonLines(jsonl)) {
    const payload = record.payload;
    if (!isRecord(payload)) continue;

    if (record.type === 'session_meta') {
      sessionId ??= nonEmptyString(payload.session_id) ?? nonEmptyString(payload.id);
      cwd = nonEmptyString(payload.cwd) ?? cwd;
      continue;
    }
    if (record.type === 'turn_context') {
      cwd = nonEmptyString(payload.cwd) ?? cwd;
      continue;
    }
    if (record.type === 'event_msg') {
      if (payload.type !== 'patch_apply_begin' && payload.type !== 'patch_apply_end') continue;
      const changes = isRecord(payload.changes) ? Object.keys(payload.changes) : [];
      const callId = nonEmptyString(payload.call_id) ?? '';
      if (payload.type === 'patch_apply_begin') {
        begun.set(callId, [...(begun.get(callId) ?? []), ...changes]);
        continue;
      }
      // A patch that failed or was declined changed nothing.
      const named = [...(begun.get(callId) ?? []), ...changes];
      begun.delete(callId);
      if (payload.success !== false) for (const path of named) filesChanged.add(path);
      continue;
    }
    if (record.type !== 'response_item') continue;

    if (payload.type === 'function_call' && payload.name === 'update_plan') {
      todos = planOf(payload.arguments) ?? todos;
      continue;
    }
    if (payload.type !== 'message') continue;
    const text = textOf(payload.content).trim();
    if (text === '') continue;
    if (payload.role === 'assistant') replies.push(text);
    else if (payload.role === 'user' && !HOST_WRITTEN_PROMPT.test(text)) prompts.push(text);
  }

  // A patch still being applied when the file was read counts as a change.
  for (const paths of begun.values()) for (const path of paths) filesChanged.add(path);
  if (sessionId === undefined) return undefined;
  return {
    source: SOURCE_TOOL.Codex,
    sessionId,
    cwd,
    prompts,
    replies,
    filesChanged: [...filesChanged],
    todos,
  };
}
