import type { SandboxLimits } from './limits.ts';
import type { JsonValue, SandboxFailure } from './protocol.ts';
import { resultCharsMax } from './reply.ts';

export type ParsedResult = { ok: true; value: JsonValue } | { ok: false; failure: SandboxFailure };

const malformed = (message: string): ParsedResult => ({
  ok: false,
  failure: { kind: 'malformed', code: 'malformed_result', message },
});

/**
 * Reads the worker's result envelope: `[0, reason]` for a value the worker refused, `[1, value]`
 * for plain data it built from primitives.
 */
export function parseResult(raw: string | null, limits: SandboxLimits): ParsedResult {
  if (raw === null || raw.length > resultCharsMax(limits)) {
    return malformed('The entry function returned more than it may');
  }
  let envelope: unknown;
  try {
    envelope = JSON.parse(raw);
  } catch {
    return malformed('The entry function returned something that could not be read');
  }
  if (!Array.isArray(envelope) || envelope.length !== 2) {
    return malformed('The entry function returned something that could not be read');
  }
  const [status, body] = envelope as [unknown, unknown];
  if (status === 1) return { ok: true, value: body as JsonValue };
  return malformed(typeof body === 'string' ? body : 'The entry function returned no usable value');
}
