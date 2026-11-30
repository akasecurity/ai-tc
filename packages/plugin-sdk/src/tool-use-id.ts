/** The longest tool call id the capture wire accepts. */
export const MAX_TOOL_USE_ID_LEN = 200;

/**
 * A host's tool call id as a capture may carry it, or undefined. The wire rejects an
 * empty or over-long id and would drop the whole capture, so one that is not a usable
 * string is left off rather than sent.
 */
export function toolUseIdOf(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  if (value.trim() === '' || value.length > MAX_TOOL_USE_ID_LEN) return undefined;
  return value;
}
