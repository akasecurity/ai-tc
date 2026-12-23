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
