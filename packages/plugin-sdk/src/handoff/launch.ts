import type { HandoffTarget } from '@akasecurity/schema';

import type { BareCommandDeps } from '../bare-command.ts';
import {
  BareCommandUnsupportedError,
  cmdLineHazard,
  planBareCommand,
  quoteCommandLine,
} from '../bare-command.ts';
import { HANDOFF_AGENTS } from './agents.ts';

/**
 * The first prompt the target agent is started with. One line that names the
 * handoff file by path; the document's content never rides the command line.
 */
export function handoffPrompt(filePath: string): string {
  return `Read the handoff file at ${filePath} and continue the task it describes. Check the working tree before trusting its summary.`;
}

export interface HandoffLaunchPlan {
  /** The first argument of the spawn. */
  file: string;
  /** Its arguments; empty when `file` is a whole quoted command line. */
  args: readonly string[];
  options: { cwd: string; shell?: true };
}

/**
 * How to start `target` in `cwd` with the prompt for `filePath`.
 *
 * On Windows the agent's command is never looked up from `cwd`: it is resolved
 * first and run by the path it resolved to, directly when that is an
 * executable and through a quoted `cmd.exe` line when it is a batch shim.
 * Throws `BareCommandUnsupportedError` when the command resolves to nothing, or
 * when the prompt cannot cross `cmd.exe`.
 */
export function planHandoffLaunch(
  target: HandoffTarget,
  filePath: string,
  cwd: string,
  deps: BareCommandDeps = {},
): HandoffLaunchPlan {
  const agent = HANDOFF_AGENTS[target];
  const args = agent.args(handoffPrompt(filePath));
  const plan = planBareCommand(agent.command, args, deps);
  if (!plan.viaShell) return { file: plan.file, args: plan.args, options: { cwd } };

  if (plan.resolved === undefined) {
    throw new BareCommandUnsupportedError(
      `${agent.command} did not resolve to a file on PATH, and it is not looked up from the repository`,
    );
  }
  const hazard = cmdLineHazard(plan.resolved, args);
  if (hazard !== undefined) {
    throw new BareCommandUnsupportedError(
      `${agent.command} resolves only to a batch shim, which must be run through cmd.exe, and ${hazard}`,
    );
  }
  return {
    file: quoteCommandLine(plan.resolved, args),
    args: [],
    options: { shell: true, cwd },
  };
}
