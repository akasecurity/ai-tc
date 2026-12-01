import type { Harness } from '@akasecurity/schema';

import { NEUTRAL } from './neutral.tsx';
import type { TranscriptTheme } from './types.ts';

const THEMES = new Map<Harness, TranscriptTheme>();

/** The theme a source's sessions are drawn in. */
export function themeFor(harness: Harness): TranscriptTheme {
  return THEMES.get(harness) ?? NEUTRAL;
}
