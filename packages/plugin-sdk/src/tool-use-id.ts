import { EventMetadata } from '@akasecurity/schema';

const TOOL_USE_ID = EventMetadata.shape.toolUseId.unwrap();

/**
 * A host's tool call id as a capture may carry it, or undefined. The wire rejects an
 * empty or over-long id and would drop the whole capture, so one that is not a usable
 * string is left off rather than sent.
 */
export function toolUseIdOf(value: unknown): string | undefined {
  const parsed = TOOL_USE_ID.safeParse(value);
  return parsed.success && parsed.data.trim() !== '' ? parsed.data : undefined;
}
