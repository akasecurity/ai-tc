import * as z from 'zod';

import { DetectionCategory } from './finding.ts';

export const PolicyTarget = z
  .union([z.object({ ruleId: z.string() }), z.object({ category: DetectionCategory })])
  .meta({ id: 'PolicyTarget' });
export type PolicyTarget = z.infer<typeof PolicyTarget>;
