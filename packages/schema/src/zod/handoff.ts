import * as z from 'zod';

import { SourceTool } from './harness-map.ts';

/**
 * The agents whose session can be handed off: the ones a handoff document can
 * be built from. A subset of `SourceTool` named by member, so it can carry no
 * id that vocabulary does not define. No `.meta({ id })`: nothing routes this
 * shape.
 */
export const HandoffSource = SourceTool.extract(['ClaudeCode', 'Codex']);
export type HandoffSource = z.infer<typeof HandoffSource>;

/** The agents a session can be handed off to. */
export const HandoffTarget = SourceTool.extract([
  'ClaudeCode',
  'Codex',
  'Cursor',
  'Copilot',
  'Antigravity',
]);
export type HandoffTarget = z.infer<typeof HandoffTarget>;

/**
 * The attribute bag of a `handoff` audit event: which agent the session came
 * from, which agent it was handed to, the session, how many values were masked
 * in the handoff document, and whether the target agent was started. It carries
 * no prompt text, file path or masked value.
 */
export const HandoffAttributes = z
  .object({
    source_tool: HandoffSource,
    target_tool: HandoffTarget,
    session_id: z.string().min(1),
    masked_count: z.number().int().nonnegative(),
    // False when the document was only printed (`--print`) or the target agent
    // could not be started.
    launched: z.boolean(),
  })
  .catchall(z.unknown());
export type HandoffAttributes = z.infer<typeof HandoffAttributes>;

/** One entry of an agent's todo list, with the status the agent gave it. */
export const HandoffTodo = z.object({ text: z.string(), status: z.string() });
export type HandoffTodo = z.infer<typeof HandoffTodo>;

/**
 * What a handoff document is built from: one agent session, reduced to the
 * parts another agent needs to continue it. Every text here is RAW, exactly as
 * the transcript holds it; masking happens when the document is built.
 */
export const HandoffSession = z.object({
  source: HandoffSource,
  sessionId: z.string().min(1),
  // The directory the session was last working in, when the transcript names one.
  cwd: z.string().optional(),
  // What the user typed, oldest first.
  prompts: z.array(z.string()),
  // The agent's text replies, oldest first, without tool calls or tool output.
  replies: z.array(z.string()),
  // The files the session wrote or edited, each once, in first-touch order.
  filesChanged: z.array(z.string()),
  // The todo list as the agent last wrote it; empty when it kept none.
  todos: z.array(HandoffTodo),
});
export type HandoffSession = z.infer<typeof HandoffSession>;

/** The output of `git status --short` and `git diff --stat` in the session's repository. */
export const HandoffGitState = z.object({ status: z.string(), diffStat: z.string() });
export type HandoffGitState = z.infer<typeof HandoffGitState>;

/** A built handoff document: the masked text, and how many values were masked in it. */
export const HandoffDocument = z.object({
  text: z.string(),
  maskedCount: z.number().int().nonnegative(),
});
export type HandoffDocument = z.infer<typeof HandoffDocument>;
