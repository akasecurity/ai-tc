import { runInNewContext } from 'node:vm';

import type { PolicyScriptRun, PolicyScriptSandbox } from '@akasecurity/plugin-sdk';
import type { PolicyScriptContext } from '@akasecurity/schema';

export interface InProcessSandbox extends PolicyScriptSandbox {
  readonly calls: PolicyScriptContext[];
}

/**
 * Stands in for the sandbox where a case is about what the runtime does with an answer, so it does
 * not wait on a worker thread or a wall clock. The source runs in this process, which is no
 * isolation at all; the real sandbox is exercised in `policy-scripts-sandbox.test.ts`.
 */
export function inProcessSandbox(
  options: { durationMs?: number; answer?: (source: string) => PolicyScriptRun | undefined } = {},
): InProcessSandbox {
  const calls: PolicyScriptContext[] = [];
  const durationMs = options.durationMs ?? 0;
  return {
    calls,
    run(source, context) {
      calls.push(context);
      const forced = options.answer?.(source);
      if (forced !== undefined) return Promise.resolve(forced);
      try {
        const run: unknown = runInNewContext(
          `${source}\n;typeof run === 'function' ? run : undefined;`,
        );
        if (typeof run !== 'function') {
          return Promise.resolve({ ok: false, reason: 'error', durationMs });
        }
        const value = (run as (ctx: unknown) => unknown)(JSON.parse(JSON.stringify(context)));
        return Promise.resolve({ ok: true, value, durationMs });
      } catch {
        return Promise.resolve({ ok: false, reason: 'error', durationMs });
      }
    },
  };
}
