import type { HandoffTarget } from '@akasecurity/schema';
import { SOURCE_TOOL } from '@akasecurity/schema';

export interface HandoffAgent {
  /** The agent's name as shown to the user. */
  label: string;
  /** The command that starts the agent's interactive CLI. */
  command: string;
  /** The arguments that start it with `prompt` as its first prompt. */
  args: (prompt: string) => string[];
}

/** How each agent a session can be handed to is named and started. */
export const HANDOFF_AGENTS: Record<HandoffTarget, HandoffAgent> = {
  [SOURCE_TOOL.ClaudeCode]: { label: 'Claude Code', command: 'claude', args: (p) => [p] },
  [SOURCE_TOOL.Codex]: { label: 'Codex', command: 'codex', args: (p) => [p] },
  [SOURCE_TOOL.Cursor]: { label: 'Cursor', command: 'agent', args: (p) => [p] },
  [SOURCE_TOOL.Copilot]: { label: 'GitHub Copilot', command: 'copilot', args: (p) => ['-i', p] },
  [SOURCE_TOOL.Antigravity]: { label: 'Antigravity', command: 'agy', args: (p) => ['-i', p] },
};
