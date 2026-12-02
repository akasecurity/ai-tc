import type { SandboxLimits } from './limits.ts';

export type JsonValue =
  string | number | boolean | null | readonly JsonValue[] | { readonly [key: string]: JsonValue };

export const SANDBOX_FAILURE_KINDS = [
  'timeout',
  'memory',
  'error',
  'malformed',
  'unavailable',
] as const;
export type SandboxFailureKind = (typeof SANDBOX_FAILURE_KINDS)[number];

export const SANDBOX_FAILURE_CODES = [
  'wall_clock',
  'instructions',
  'out_of_memory',
  'syntax',
  'missing_entry',
  'source_too_large',
  'thrown',
  'malformed_result',
  'input_too_large',
  'bad_input',
  'busy',
  'starved',
  'sandbox_failed',
] as const;
export type SandboxFailureCode = (typeof SANDBOX_FAILURE_CODES)[number];

export interface SandboxFailure {
  kind: SandboxFailureKind;
  code: SandboxFailureCode;
  message: string;
  /** One-based position in the script's source, where the fault has one. */
  line?: number;
  column?: number;
}

export type SandboxWorkerRequest =
  | {
      mode: 'run';
      source: string;
      entry: string;
      /** The arguments as one JSON list. */
      argsJson: string;
      captureConsole: boolean;
    }
  | { mode: 'validate'; source: string; entry: string };

export interface SandboxWorkerReply {
  /** `result` is the returned value as JSON, not yet parsed; null for a validation. */
  outcome: { ok: true; result: string | null } | { ok: false; failure: SandboxFailure };
  durationMs: number;
  console: string[];
  /** The run grew its engine's memory past the starting size. */
  memoryGrew: boolean;
}

export type SandboxWorkerMessage =
  /** `cpuMs` is what the thread has spent on a CPU so far, and so before the next run. */
  { kind: 'ready'; cpuMs: number } | { kind: 'reply'; reply: SandboxWorkerReply };

export interface SandboxWorkerData {
  limits: SandboxLimits;
  /** Where the interpreter's WebAssembly file is; beside its package when absent. */
  wasmUrl?: string;
}
