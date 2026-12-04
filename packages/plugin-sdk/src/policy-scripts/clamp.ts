import type { ActionTaken } from '@akasecurity/schema';
import { DEFAULT_ACTIONS, strongerAction } from '@akasecurity/schema';

export interface ClampInputs {
  /** The action a script asked for, or the fallback an attachment names. */
  asked: ActionTaken;
  /** What the fixed policy resolves to for the finding. */
  fixed: ActionTaken;
  category: string;
  /** Whether the attachment lets this answer be less strict than the fixed action. */
  mayLower: boolean;
  /** Categories the organization holds at the fixed action. */
  locked: ReadonlySet<string>;
  /** What the machine or the application sets as the least for this finding. */
  floor: ActionTaken | undefined;
}

export interface Clamped {
  action: ActionTaken;
  /** Whether the host held the answer to something stricter than it asked for. */
  clamped: boolean;
}

/**
 * Holds an answer to the least the host allows. An answer is never less strict than the fixed action
 * where the attachment may not lower or the category is held, never less strict than the floor the
 * machine or the application sets, and never less strict than what the product ships as the least
 * for the category. A stricter answer passes unchanged.
 */
export function clampAction(input: ClampInputs): Clamped {
  const { asked, fixed, category, mayLower, locked, floor } = input;
  let least: ActionTaken = 'allow';
  if (!mayLower || locked.has(category)) least = fixed;
  if (floor !== undefined) least = strongerAction(least, floor);
  const shipped = (DEFAULT_ACTIONS as Partial<Record<string, ActionTaken>>)[category];
  if (shipped !== undefined) least = strongerAction(least, shipped);
  const action = strongerAction(asked, least);
  return { action, clamped: action !== asked };
}
