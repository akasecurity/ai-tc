import type { PolicyScriptRun, PolicyScriptSandbox } from '@akasecurity/plugin-sdk';
import type { Sandbox, SandboxFailure, SandboxOptions } from '@akasecurity/sandbox';
import { createSandbox } from '@akasecurity/sandbox';
import { POLICY_SCRIPT_LIMITS } from '@akasecurity/schema';

/**
 * How long the worker has to start and prepare its interpreter. Measured at about 80 ms, and about
 * 280 ms with a CPU shared three ways; a hook that cannot get one in this time decides without
 * scripts rather than wait.
 */
const SANDBOX_START_MS = 1_500;

/** The function a policy script defines. */
const ENTRY = 'run';

/**
 * Where a failure of the sandbox lands among the reasons a script gave no answer. A failure the
 * sandbox reports about its own host, not the script, is `sandbox_unavailable`.
 */
function reasonOf(failure: SandboxFailure): Extract<PolicyScriptRun, { ok: false }>['reason'] {
  switch (failure.kind) {
    case 'timeout':
      return 'timeout';
    case 'memory':
      return 'memory';
    case 'malformed':
      return 'malformed';
    case 'unavailable':
      return 'sandbox_unavailable';
    case 'error':
      return failure.code === 'bad_input' ? 'sandbox_unavailable' : 'error';
  }
}

/**
 * In a plugin's bundled scripts the worker and the interpreter's WebAssembly file sit beside the
 * script that is running; run from source, the sandbox package finds both itself.
 */
function bundledFiles(): { workerUrl: URL; wasmUrl: URL } | undefined {
  if (import.meta.url.endsWith('.ts')) return undefined;
  return {
    workerUrl: new URL('./script-worker.js', import.meta.url),
    wasmUrl: new URL('./quickjs.wasm', import.meta.url),
  };
}

export interface PolicyScriptSandboxHandle extends PolicyScriptSandbox {
  close(): Promise<void>;
}

/**
 * Runs policy scripts in the shared sandbox with the limits one run of a script has: a short wall
 * clock, since the call waits for it, and the sandbox's own instruction and memory budgets.
 */
export function createPolicyScriptSandbox(
  options: Pick<SandboxOptions, 'workerUrl' | 'wasmUrl'> & { sandbox?: Sandbox } = {},
): PolicyScriptSandboxHandle {
  const bundled = bundledFiles();
  const workerUrl = options.workerUrl ?? bundled?.workerUrl;
  const wasmUrl = options.wasmUrl ?? bundled?.wasmUrl;
  const sandbox =
    options.sandbox ??
    createSandbox({
      limits: {
        wallClockMs: POLICY_SCRIPT_LIMITS.runMs,
        sourceChars: POLICY_SCRIPT_LIMITS.sourceChars,
      },
      pool: { maxConcurrency: 1, startupTimeoutMs: SANDBOX_START_MS },
      ...(workerUrl === undefined ? {} : { workerUrl }),
      ...(wasmUrl === undefined ? {} : { wasmUrl }),
    });
  return {
    async run(source, context) {
      const result = await sandbox.run({ source, entry: ENTRY, args: [context] });
      return result.status === 'ok'
        ? { ok: true, value: result.value, durationMs: result.durationMs }
        : { ok: false, reason: reasonOf(result.failure), durationMs: result.durationMs };
    },
    close: () => sandbox.close(),
  };
}
