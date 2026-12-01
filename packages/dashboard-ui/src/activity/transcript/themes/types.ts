import type { TranscriptStep } from '@akasecurity/schema';
import type { ReactNode } from 'react';

import type { ReadWhole } from '../parts.tsx';

export interface StepProps {
  step: TranscriptStep;
  locale: string;
  /** The step's AKA notes, already built. A theme only places them. */
  notes: ReactNode;
  onReadWhole: ReadWhole;
}

/** A source's look: class names and a step renderer, with no data logic. */
export interface TranscriptTheme {
  id: string;
  /** Class names of the scroll body. */
  shell: string;
  /** Class names of one turn. */
  turn: string;
  /** Renders a step of any kind. */
  Step: (props: StepProps) => ReactNode;
}
