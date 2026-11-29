// The canonical form of a detected value, as an exception grant identifies it.
//
// One email address or phone number is written many ways: an address in mixed
// case, a number with brackets, dots or dashes. A grant keyed on the exact text
// covers only the spelling that was approved, so these rules reduce a value to
// one form before it is fingerprinted. Every other rule keeps its value as
// detected.
//
// A canonical form may only merge spellings of the SAME value. It never strips
// a plus tag or dots from an email local part, and never drops a country code a
// rule needs to tell two numbers apart.

const EMAIL_RULE = 'core-pii/email';
const US_PHONE_RULE = 'core-pii/phone-us';
const INTL_PHONE_RULE = 'core-pii/phone-intl';

/** The rules whose grants match every spelling of a value, not one exact spelling. */
export const CANONICAL_GRANT_RULES: readonly string[] = [
  EMAIL_RULE,
  US_PHONE_RULE,
  INTL_PHONE_RULE,
];

function digitsOf(value: string): string {
  return value.replace(/\D/g, '');
}

/**
 * `value` in the form an exception grant for `ruleId` is fingerprinted over:
 * - an email address, trimmed and lowercased;
 * - a US phone number, as its ten digits (a leading country code 1 is dropped);
 * - an international phone number, as its digits;
 * - anything else, unchanged.
 */
export function canonicalGrantValue(ruleId: string, value: string): string {
  switch (ruleId) {
    case EMAIL_RULE:
      return value.trim().toLowerCase();
    case US_PHONE_RULE: {
      const digits = digitsOf(value);
      return digits.length === 11 && digits.startsWith('1') ? digits.slice(1) : digits;
    }
    case INTL_PHONE_RULE:
      return digitsOf(value);
    default:
      return value;
  }
}
