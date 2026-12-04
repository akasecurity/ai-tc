import { redact, scanForMasking } from '@akasecurity/detections';
import { bundledMaskingRules } from '@akasecurity/plugin-sdk';
import type { DetectionCategory, Rule } from '@akasecurity/schema';

export const TRANSCRIPT_MASKED_CATEGORIES: readonly DetectionCategory[] = [
  'secret',
  'pii',
  'phi',
  'financial',
];

const BLANKET = '[REDACTED]';

let maskingRules: Rule[] | undefined;

function rulesForMasking(): Rule[] | null {
  if (maskingRules !== undefined) return maskingRules;
  const bundled = bundledMaskingRules();
  if (bundled === null) return null;
  const filtered = bundled.filter((rule) => TRANSCRIPT_MASKED_CATEGORIES.includes(rule.category));
  if (filtered.length === 0) return null;
  maskingRules = filtered;
  return maskingRules;
}

/** Fail-secure: a scan that cannot run returns a blanket marker, never the text. */
export function transcriptMask(text: string): string {
  if (text === '') return text;
  try {
    const rules = rulesForMasking();
    if (rules === null) return BLANKET;
    const scanned = scanForMasking(text, rules);
    if (scanned === null) return BLANKET;
    return redact(
      text,
      scanned.redactions.filter((f) => TRANSCRIPT_MASKED_CATEGORIES.includes(f.category)),
    );
  } catch {
    return BLANKET;
  }
}
