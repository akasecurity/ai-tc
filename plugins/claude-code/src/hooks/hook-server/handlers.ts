// The hooks the server runs, each as the same pipeline its node entry runs with
// the same fail-open handling: an error leaves stdout empty and is counted.
// Each name is also the script the client falls back to (scripts/<name>.js).
import { chdir } from 'node:process';

import type { HookFailOpenReason } from '@akasecurity/plugin-sdk';
import { LARGE_INPUT_THRESHOLD_CHARS, loadConfig } from '@akasecurity/plugin-sdk';

import {
  postToolUseWithCredentials,
  preToolUseWithCredentials,
} from '../../credentials/tool-use.ts';
import type { TranscriptSweeper } from '../../credentials/transcript-restore.ts';
import { forgetAccountChecks } from '../account-stamp.ts';
import { runMessageDisplay } from '../message-display-run.ts';
import { callScanDeadline, runPostToolUse } from '../post-tool-use-run.ts';
import { runPreToolUse, toolCallScanDeadline } from '../pre-tool-use-run.ts';
import type { HookOutput } from '../shared.ts';
import { countFailOpen, parseJson } from '../shared.ts';
import { runStop } from '../stop-run.ts';
import { closingGateways, dropHeldGateway } from '../store-health.ts';
import { promptScanDeadline, runUserPromptSubmit } from '../user-prompt-submit-run.ts';
import { applyRequestEnv } from './request-env.ts';
import type { HookHandler } from './server.ts';
import { hookServerTakesToolCalls } from './serves.ts';
import type { HookRequest } from './wire.ts';

/** The standard error text a hook wrote, to the server's log rather than to a terminal nobody reads. */
async function capturingStderr<T>(
  sink: (text: string) => void,
  work: () => Promise<T>,
): Promise<T> {
  const stream = process.stderr;
  const original = stream.write.bind(stream);
  stream.write = (chunk: string | Uint8Array, ...rest: unknown[]): boolean => {
    sink(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
    const callback = rest.find((r): r is () => void => typeof r === 'function');
    callback?.();
    return true;
  };
  try {
    return await work();
  } finally {
    stream.write = original;
  }
}

/** Runs `run` with the request's environment and working directory in place. */
async function withRequestState<T>(
  request: { cwd: string | undefined; env: Readonly<Record<string, string>> },
  sink: (text: string) => void,
  run: () => Promise<T>,
): Promise<T> {
  const previousCwd = process.cwd();
  const restoreEnv = applyRequestEnv(request.env);
  try {
    if (request.cwd !== undefined) {
      try {
        chdir(request.cwd);
      } catch {
        // A directory that is gone: the hook runs in the server's own working
        // directory; the paths it reads from the payload are unaffected.
      }
    }
    return await capturingStderr(sink, () => closingGateways(run));
  } finally {
    restoreEnv();
    try {
      chdir(previousCwd);
    } catch {
      // Nothing to go back to.
    }
  }
}

/** A hook's pipeline, given what the hook read and where it writes. */
type HookRun = (
  input: Record<string, unknown>,
  emit: (output: HookOutput) => Promise<void>,
) => Promise<unknown>;

function handlerFor(
  run: HookRun,
  log: (line: string) => void,
  threw: HookFailOpenReason,
): HookHandler {
  return (request) =>
    withRequestState(request, log, async () => {
      // A machine with the vault turned on keeps the node hook: that path opens
      // the vault's own store handle per call, which this process does not hold.
      try {
        if (!hookServerTakesToolCalls(loadConfig().settings)) return null;
      } catch {
        return null;
      }
      // The session's account is checked afresh for each call, as each node hook does.
      forgetAccountChecks();
      const written: string[] = [];
      const emit = (output: HookOutput): Promise<void> => {
        written.push(JSON.stringify(output));
        return Promise.resolve();
      };
      try {
        const input = parseJson(request.payload);
        if (input) await run(input, emit);
      } catch {
        countFailOpen(threw);
        // Whatever failed may be the store; the next hook opens it afresh.
        await dropHeldGateway();
      }
      return written.join('');
    });
}

export function preToolUseHandler(
  log: (line: string) => void,
  sweeper?: TranscriptSweeper,
): HookHandler {
  return handlerFor(
    (input, emit) =>
      preToolUseWithCredentials(
        input,
        emit,
        (i, e) => runPreToolUse(i, e, { mode: 'hook', scanDeadline: toolCallScanDeadline() }),
        {
          persistent: true,
          onValuesUsed: (sessionId) => sweeper?.schedule(sessionId),
        },
      ),
    log,
    'pre-tool-use-threw',
  );
}

export function postToolUseHandler(
  log: (line: string) => void,
  sweeper?: TranscriptSweeper,
): HookHandler {
  return handlerFor(
    (input, emit) =>
      postToolUseWithCredentials(
        input,
        emit,
        (i, e) => runPostToolUse(i, e, { scanDeadline: callScanDeadline() }),
        {
          persistent: true,
          onValuesUsed: (sessionId) => sweeper?.schedule(sessionId),
        },
      ),
    log,
    'post-tool-use-threw',
  );
}

export function userPromptSubmitHandler(log: (line: string) => void): HookHandler {
  return handlerFor(
    (input, emit) => runUserPromptSubmit(input, emit, { scanDeadline: promptScanDeadline() }),
    log,
    'user-prompt-submit-threw',
  );
}

export function stopHandler(log: (line: string) => void): HookHandler {
  return handlerFor(runStop, log, 'stop-threw');
}

export function messageDisplayHandler(log: (line: string) => void): HookHandler {
  return handlerFor(runMessageDisplay, log, 'message-display-threw');
}

/**
 * Whether the server answers FALLBACK to a request as soon as it arrives, so the
 * client runs the node hook at once. A prompt that may reach the bounded
 * large-input scan is refused when that scan cannot finish; a node hook started
 * at once has the host's whole timeout to finish the scan or reach that refusal,
 * which a request that first waited in the queue does not. The payload's length
 * is at least the prompt's, so no such prompt is let through.
 *
 * This covers the refusal only. Any other prompt the server starts just before
 * the client gives up can still be handled twice, once here and once by the node
 * hook the client falls back to; the cost is a duplicate prompt record.
 */
export function declinedOnArrival(request: HookRequest): boolean {
  return (
    request.hook === 'user-prompt-submit' && request.payload.length >= LARGE_INPUT_THRESHOLD_CHARS
  );
}

/** Every hook the server runs, by the name the client sends. */
export function hookServerHandlers(
  log: (line: string) => void,
  sweeper?: TranscriptSweeper,
): Map<string, HookHandler> {
  return new Map<string, HookHandler>([
    ['pre-tool-use', preToolUseHandler(log, sweeper)],
    ['post-tool-use', postToolUseHandler(log, sweeper)],
    ['user-prompt-submit', userPromptSubmitHandler(log)],
    ['stop', stopHandler(log)],
    ['message-display', messageDisplayHandler(log)],
  ]);
}
