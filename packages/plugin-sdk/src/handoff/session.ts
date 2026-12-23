import type { HandoffSource } from '@akasecurity/schema';

/** One entry of an agent's todo list, with the status the agent gave it. */
export interface HandoffTodo {
  text: string;
  status: string;
}

/**
 * What a handoff document is built from: one agent session, reduced to the
 * parts another agent needs to continue it. Every text here is RAW, exactly as
 * the transcript holds it; masking happens when the document is built.
 */
export interface HandoffSession {
  source: HandoffSource;
  sessionId: string;
  /** The directory the session was last working in, when the transcript names one. */
  cwd: string | undefined;
  /** What the user typed, oldest first. */
  prompts: readonly string[];
  /** The agent's text replies, oldest first, without tool calls or tool output. */
  replies: readonly string[];
  /** The files the session wrote or edited, each once, in first-touch order. */
  filesChanged: readonly string[];
  /** The todo list as the agent last wrote it; empty when it kept none. */
  todos: readonly HandoffTodo[];
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/** The parsed records of a newline-delimited JSON file; a malformed line is skipped. */
export function* jsonLines(jsonl: string): Generator<Record<string, unknown>> {
  for (const line of jsonl.split('\n')) {
    const trimmed = line.trim();
    if (trimmed === '') continue;
    try {
      const record: unknown = JSON.parse(trimmed);
      if (isRecord(record)) yield record;
    } catch {
      // A truncated or partial line is not a record.
    }
  }
}

export function nonEmptyString(value: unknown): string | undefined {
  return typeof value === 'string' && value !== '' ? value : undefined;
}
