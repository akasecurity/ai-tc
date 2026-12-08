/**
 * The worker-thread side of the isolated scan. Runs the detection engine on a
 * thread of its own so the parent can kill work that never returns:
 * `worker.terminate()` reaches V8's execution terminator, which interrupts a
 * spinning regex mid-exec where nothing on the calling thread can.
 *
 * Three kinds of job cross the wire, and each is an unbounded call that a
 * hostile pattern can hang:
 *
 *   - `probe` runs the adversarial timing battery against ONE rule. The battery
 *     works by driving the rule's own pattern into backtracking, so measuring a
 *     rule is itself a way to hang on it — which is exactly why the measurement
 *     belongs on this side of the thread boundary.
 *   - `scan` runs the ruleset that arrived over `workerData` against one field.
 *   - `mask` runs `scanForMasking` with that whole ruleset over one text, so
 *     every chunk and window of it is scanned by one `scan()` call over all
 *     the rules.
 *
 * A `scan` job normally makes ONE `scan()` call over the whole ruleset. With
 * `attribute` set it first scans each `unverified` rule ALONE, posting the
 * rule's index before it starts, so whichever index the parent saw last names
 * the rule that was running when it pulled the plug — a terminated worker
 * cannot report anything itself, so the progress has to run ahead of the work.
 * Those per-rule findings are discarded and the combined pass is still what
 * answers: a rule with `requiresNearby` is only corroborated when its
 * neighbours are in the same `scan()`, so returning rule-by-rule results would
 * silently drop findings. The parent only asks for attribution after a scan has
 * already timed out, so the extra pass never lands on the happy path.
 *
 * Node loads this file directly on both paths: the published plugin runs the
 * bundled `scripts/scan-worker.js`, while the repo and vitest hand Node this
 * `.ts` and let it strip the types. Two constraints follow, and neither shows
 * up until the repo path runs:
 *
 *   - Plain type annotations only. No enums, no parameter properties, nothing
 *     that needs a real compile rather than an erase.
 *   - Nothing from this package that reaches the generated packs.
 *     `rule-packs.ts` pulls in `bundled-packs.generated.ts`, whose per-rule JSON
 *     imports carry no import attributes and so fail outright under raw Node.
 *     The ruleset arrives over `workerData`, so there is nothing here to want
 *     from it. A leaf module is fine and there is one: `work-clock.ts`, whose
 *     only import is a TYPE and therefore erased — it resolves nothing at
 *     runtime. Check that before adding another; the test that would catch a
 *     regression is `test/e2e/scan-worker-bundle.e2e.test.ts` in each plugin,
 *     which drives the BUILT worker, since this constraint has no symptom until
 *     the module is actually loaded.
 */
import { parentPort, workerData } from 'node:worker_threads';

import type { ScanContext } from '@akasecurity/detections';
import { checkRuleTiming, scan, scanForMasking } from '@akasecurity/detections';
import type { Rule } from '@akasecurity/schema';
import { EventKind } from '@akasecurity/schema';

import type { ScanWorkerData, ScanWorkerJob, ScanWorkerMessage } from './isolated-scan-protocol.ts';
import { workClockMs } from './work-clock.ts';

// Null only when this module is loaded on the main thread, which nothing in the
// product does. Throwing reaches the parent as a worker 'error' — the one
// channel a worker still has before it has answered anything.
if (!parentPort) throw new Error('[aka] scan-worker must be loaded on a worker thread');
const port = parentPort;

const { verified, unverified } = workerData as ScanWorkerData;
const ruleset: Rule[] = [...verified, ...unverified];

function post(message: ScanWorkerMessage): void {
  port.postMessage(message);
}

// The regions a job may carry, or undefined: a list of at most MAX_REGIONS
// integer spans inside the text, each non-empty, sorted and not overlapping. A
// list that is anything else is ignored whole, so the scan keeps every rule.
const MAX_REGIONS = 64;
function validRegions(
  value: unknown,
  length: number,
): { start: number; end: number; filePath?: string }[] | undefined {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_REGIONS) return undefined;
  let previousEnd = 0;
  for (const region of value as unknown[]) {
    if (typeof region !== 'object' || region === null) return undefined;
    const { start, end, filePath } = region as {
      start?: unknown;
      end?: unknown;
      filePath?: unknown;
    };
    if (filePath !== undefined && typeof filePath !== 'string') return undefined;
    if (typeof start !== 'number' || typeof end !== 'number') return undefined;
    if (!Number.isInteger(start) || !Number.isInteger(end)) return undefined;
    if (start < previousEnd || start >= end || end > length) return undefined;
    previousEnd = end;
  }
  return value as { start: number; end: number; filePath?: string }[];
}

port.on('message', (job: ScanWorkerJob) => {
  try {
    if (job.kind === 'probe') {
      // The corroborating clock reads THIS thread's CPU, which is the whole
      // reason the measurement belongs on this side of the boundary twice over:
      // a pattern that never returns can be killed here, and the work it did
      // can be attributed here. `process.cpuUsage()` would sum the parent
      // thread's too — see `work-clock.ts`.
      const { verdict, worstMs, corroboratedMs } = checkRuleTiming(job.rule, workClockMs);
      post({ kind: 'probed', id: job.id, verdict, worstMs, corroboratedMs });
      return;
    }
    if (job.kind === 'mask') {
      const masked = scanForMasking(job.text, ruleset);
      if (masked === null) {
        post({ kind: 'failed', id: job.id, message: 'the scan could not cover the whole text' });
        return;
      }
      post({
        kind: 'masked',
        id: job.id,
        redactions: masked.redactions,
        findings: masked.findings,
      });
      return;
    }
    // The wire is plain data, so the type on `ScanJob.eventKind` holds only for
    // a caller that went through the compiler. An unknown kind would quietly
    // skip every rule scoped by `appliesTo.eventKinds`; refuse the job instead,
    // which the parent reports and answers with an in-process scan.
    if (job.eventKind !== undefined && !EventKind.safeParse(job.eventKind).success) {
      post({
        kind: 'failed',
        id: job.id,
        message: `unknown event kind ${JSON.stringify(job.eventKind)}`,
      });
      return;
    }
    const writtenRegions = validRegions(job.writtenRegions, job.text.length);
    const context: ScanContext | undefined =
      job.filePath === undefined && job.eventKind === undefined && writtenRegions === undefined
        ? undefined
        : { filePath: job.filePath, eventKind: job.eventKind, writtenRegions };
    if (job.attribute) {
      for (const [index, rule] of unverified.entries()) {
        post({ kind: 'progress', index });
        scan(job.text, [rule], context);
      }
      // -1 = past the attributable stage. A hang from here on is in the
      // combined pass, which the parent must NOT pin on any single rule.
      post({ kind: 'progress', index: -1 });
    }
    post({ kind: 'result', id: job.id, findings: scan(job.text, ruleset, context) });
  } catch (error) {
    post({
      kind: 'failed',
      id: job.id,
      message: error instanceof Error ? error.message : 'the job failed',
    });
  }
});

// Last, so the parent starts its deadline only once this thread can actually
// take a job. Charging module load to the first job's budget would make a cold
// or contended machine — a Windows runner scanning a freshly written script,
// say — look like a rule that hung.
post({ kind: 'ready' });
