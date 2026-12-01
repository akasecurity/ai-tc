import { dropShieldedFindings, redact, scan, shieldPointers } from '@akasecurity/detections';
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
  maskingRules = bundled.filter((rule) => TRANSCRIPT_MASKED_CATEGORIES.includes(rule.category));
  return maskingRules;
}

/** Fail-secure: a scan that cannot run returns a blanket marker, never the text. */
export function transcriptMask(text: string): string {
  if (text === '') return text;
  try {
    const rules = rulesForMasking();
    if (rules === null) return BLANKET;
    const shielded = shieldPointers(text);
    const findings = dropShieldedFindings(scan(shielded.text, rules), shielded.spans).filter((f) =>
      TRANSCRIPT_MASKED_CATEGORIES.includes(f.category),
    );
    return redact(text, findings);
  } catch {
    return BLANKET;
  }
}
