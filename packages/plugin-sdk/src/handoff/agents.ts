import type { HandoffTarget } from '@akasecurity/schema';
import { SOURCE_TOOL } from '@akasecurity/schema';

export interface HandoffAgent {
  /** The word that names the agent on the `aka handoff` command line. */
  name: string;
  /** The agent's name as shown to the user. */
  label: string;
  /** The command that starts the agent's interactive CLI. */
  command: string;
  /** The arguments that start it with `prompt` as its first prompt. */
  args: (prompt: string) => string[];
}

/** How each agent a session can be handed to is named and started. */
export const HANDOFF_AGENTS: Record<HandoffTarget, HandoffAgent> = {
  [SOURCE_TOOL.ClaudeCode]: {
    name: 'claude',
    label: 'Claude Code',
    command: 'claude',
    args: (p) => [p],
  },
  [SOURCE_TOOL.Codex]: { name: 'codex', label: 'Codex', command: 'codex', args: (p) => [p] },
  [SOURCE_TOOL.Cursor]: { name: 'cursor', label: 'Cursor', command: 'agent', args: (p) => [p] },
  [SOURCE_TOOL.Copilot]: {
    name: 'copilot',
    label: 'GitHub Copilot',
    command: 'copilot',
    args: (p) => ['-i', p],
  },
  [SOURCE_TOOL.Antigravity]: {
    name: 'antigravity',
    label: 'Antigravity',
    command: 'agy',
    args: (p) => ['-i', p],
  },
};
