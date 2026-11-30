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

const NAME_RULE = 'core-pii/name';
const ADDRESS_RULE = 'core-pii/home-address';

/** The keyword rules whose value is the text written after the keyword. */
export const VALUE_CAPTURE_RULES: readonly string[] = [NAME_RULE, ADDRESS_RULE];

function canonicalWords(value: string): string {
  return value
    .toLowerCase()
    .replace(/[,.;:'"]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * `value` in the form an identity allow rule for `ruleId` is fingerprinted
 * over: the grant form for email and phone, and for a name or postal address,
 * lowercased with punctuation dropped and whitespace collapsed.
 */
export function identityCanonicalValue(ruleId: string, value: string): string {
  return VALUE_CAPTURE_RULES.includes(ruleId)
    ? canonicalWords(value)
    : canonicalGrantValue(ruleId, value);
}

// How far after a keyword a captured value may run, in words and characters.
// A name or one address line fits well inside both.
const CAPTURE_MAX_WORDS = 12;
const CAPTURE_MAX_CHARS = 160;

/**
 * The candidate values written after a name or address keyword that ends at
 * `end` in `text`: each run of whole words from the first one, shortest first,
 * stopping at the end of the line or a closing quote. A keyword finding is the
 * label, so an identity rule matches when one of these is the person's own
 * value. Empty for any other rule.
 */
export function capturedValueCandidates(ruleId: string, text: string, end: number): string[] {
  if (!VALUE_CAPTURE_RULES.includes(ruleId)) return [];
  const rest = text.slice(end, end + CAPTURE_MAX_CHARS);
  const line = rest.split(/[\r\n"]/, 1)[0] ?? '';
  const words = line
    .trim()
    .split(/\s+/)
    .filter((word) => word.length > 0);
  const candidates: string[] = [];
  for (let n = 1; n <= Math.min(words.length, CAPTURE_MAX_WORDS); n++) {
    candidates.push(words.slice(0, n).join(' '));
  }
  return candidates;
}
