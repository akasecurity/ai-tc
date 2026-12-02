import type { SandboxLimits } from './limits.ts';
import {
  SANDBOX_FAILURE_CODES,
  SANDBOX_FAILURE_KINDS,
  type SandboxFailure,
  type SandboxWorkerReply,
} from './protocol.ts';

/** The most JSON text a result may take on the wire, counting the wrapper around the value. */
export function resultCharsMax(limits: SandboxLimits): number {
  return limits.resultChars + 64;
}

/**
 * A worker's reply with everything a script's own text reached cut to its limit; null when it is
 * not a reply. A result is left as it is, since a cut one would read as another result.
 */
export function checkReply(reply: unknown, limits: SandboxLimits): SandboxWorkerReply | null {
  if (!isRecord(reply)) return null;
  const { durationMs, memoryGrew, console } = reply;
  if (typeof durationMs !== 'number' || !Number.isFinite(durationMs) || durationMs < 0) return null;
  if (typeof memoryGrew !== 'boolean' || !Array.isArray(console)) return null;
  const lines = (console as unknown[]).slice(0, limits.consoleLines);
  if (!lines.every((line) => typeof line === 'string')) return null;
  const outcome = checkOutcome(reply.outcome, limits);
  if (outcome === null) return null;
  return {
    outcome,
    durationMs,
    memoryGrew,
    console: lines.map((line) => line.slice(0, limits.consoleLineChars)),
  };
}

function checkOutcome(
  outcome: unknown,
  limits: SandboxLimits,
): SandboxWorkerReply['outcome'] | null {
  if (!isRecord(outcome)) return null;
  if (outcome.ok === true) {
    const { result } = outcome;
    return result === null || typeof result === 'string' ? { ok: true, result } : null;
  }
  const failure = outcome.ok === false ? checkFailure(outcome.failure, limits) : null;
  return failure === null ? null : { ok: false, failure };
}

function checkFailure(failure: unknown, limits: SandboxLimits): SandboxFailure | null {
  if (!isRecord(failure)) return null;
  const kind = SANDBOX_FAILURE_KINDS.find((known) => known === failure.kind);
  const code = SANDBOX_FAILURE_CODES.find((known) => known === failure.code);
  const { message, line, column } = failure;
  if (kind === undefined || code === undefined || typeof message !== 'string') return null;
  if (!isPosition(line) || !isPosition(column)) return null;
  return {
    kind,
    code,
    message: message.slice(0, limits.errorMessageChars),
    ...(line === undefined ? {} : { line }),
    ...(column === undefined ? {} : { column }),
  };
}

function isPosition(value: unknown): value is number | undefined {
  return value === undefined || (Number.isSafeInteger(value) && (value as number) >= 0);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}
