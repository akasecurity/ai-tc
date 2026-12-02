export interface SandboxLimits {
  /**
   * Measured from the moment a ready worker is handed the run. Overrunning it ends the worker once
   * its thread has had `burnedShare` of it on a CPU.
   */
  wallClockMs: number;
  /** Interpreter interrupt polls; the engine polls about every 10,000 branches and calls. */
  instructionTicks: number;
  /** Everything a run may hold: the script's heap, its arguments and the engine's own memory. */
  memoryBytes: number;
  /** The most one allocation may ask for. Allocations add up to `memoryBytes`, not to this. */
  allocationBytes: number;
  stackBytes: number;
  sourceChars: number;
  /** The most the arguments may take as JSON text. */
  inputChars: number;
  /** The most the returned value may take as JSON text. */
  resultChars: number;
  /** The most values (numbers, strings, lists and objects together) a returned value may hold. */
  resultNodes: number;
  resultDepth: number;
  consoleLines: number;
  consoleLineChars: number;
  errorMessageChars: number;
}

export const SANDBOX_LIMITS: Readonly<SandboxLimits> = Object.freeze({
  wallClockMs: 500,
  instructionTicks: 2_000,
  memoryBytes: 48 * 1024 * 1024,
  allocationBytes: 32 * 1024 * 1024,
  stackBytes: 256 * 1024,
  sourceChars: 64 * 1024,
  inputChars: 1_000_100,
  resultChars: 64 * 1024,
  resultNodes: 2_000,
  resultDepth: 8,
  consoleLines: 100,
  consoleLineChars: 1_000,
  errorMessageChars: 500,
});

export interface SandboxPoolLimits {
  /** Runs, and so worker threads, at once in one sandbox. */
  maxConcurrency: number;
  /** How long a run waits for a slot before it is reported unavailable. */
  queueWaitMs: number;
  /** Covers spawning a worker and preparing its interpreter, which no script controls. */
  startupTimeoutMs: number;
  /** A worker is replaced after this many runs. */
  maxRunsPerWorker: number;
  /** V8 heap of a worker's own host code; the script's heap is outside it. */
  workerHeapMb: number;
  /** The share of its wall clock a run must have spent on a CPU for the overrun to be its own. */
  burnedShare: number;
  /** A run short of that after this many wall clocks is given up as one the host could not run. */
  starvedAfter: number;
}

export const SANDBOX_POOL_LIMITS: Readonly<SandboxPoolLimits> = Object.freeze({
  maxConcurrency: 2,
  queueWaitMs: 2_000,
  startupTimeoutMs: 10_000,
  maxRunsPerWorker: 1_000,
  workerHeapMb: 64,
  burnedShare: 0.3,
  starvedAfter: 4,
});
