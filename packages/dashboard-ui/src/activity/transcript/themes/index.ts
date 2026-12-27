import type { Harness } from '@akasecurity/schema';

import { CLAUDE_CODE } from './claude-code.tsx';
import { CODEX } from './codex.tsx';
import { NEUTRAL } from './neutral.tsx';
import type { TranscriptTheme } from './types.ts';

const THEMES = new Map<Harness, TranscriptTheme>([
  ['claudecode', CLAUDE_CODE],
  ['codex', CODEX],
]);

/** The theme a source's sessions are drawn in. */
export function themeFor(harness: Harness): TranscriptTheme {
  return THEMES.get(harness) ?? NEUTRAL;
}
