import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { ensureDataDirSync, writeOwnerOnlyFileSync } from '@akasecurity/persistence';

/**
 * Where a hook's fail-opens are counted, for `aka status` to render.
 *
 * Failing open is the ABSENCE of output: a hook that throws writes nothing,
 * exits 0, and the host reads that as "no opinion". That is the right contract
 * for the session and the wrong one for the person asking whether the plugin
 * is working — a hook throwing on every call leaves no trace anywhere, and
 * every other file beside this one describes a control plane that is simply
 * not being written to. This tally is the trace.
 *
 * It counts two things first of all. One is a throw that ESCAPES a hook's main() —
 * one the code did not anticipate. The other is a PARTIAL SCAN: a hook that
 * acted on what it did scan but let the rest of the content through
 * unscanned, because the response-scan deadline cut the scan short, the
 * response size bound cut text out of the fields before the scan began, or —
 * on a host with no channel to refuse it — a bounded scan of a large field did
 * not finish. Both
 * are content the host received with no verdict on it, which is what "failed
 * open" means to the person reading `aka status`; a partial scan is just the
 * case where some of the content did get one.
 *
 * Four faults a hook gets past are counted as well, each under a reason of its
 * own (HOOK_FAIL_OPEN_REASONS): one in the session account handling, a mod
 * helper that threw, a hook that ran out of time in the hook server, and a scan
 * that ran without one of the installed rules.
 *
 * Nothing softer is counted. The other fail-opens main() absorbs are not:
 * stdin that never arrives or does not parse, a store or runtime fault the
 * hook's own handling already turns into a quiet allow. And the environmental
 * faults that do throw out of main(), a data home that is not a directory or
 * not writable, are the same ones that leave this file unwritable. So a count
 * here is a floor on unexpected throws and partial scans, not a measure of how
 * often a machine scanned nothing.
 *
 * In the DATA dir beside the forward tallies, and deliberately NOT in the
 * attachment's derived-file list: a hook that fails open on a standalone
 * machine is the same fault, and a detach must not zero a count that is not
 * about the attachment.
 */
export const HOOK_FAIL_OPENS_FILENAME = 'hook-fail-opens.json';

/**
 * What a fail-open can be counted under: the hook whose main() threw or ran out
 * of time in the plugin's own watchdog, or the part of a hook that let something
 * through. A closed list, so a caller cannot put text of its own into the file.
 */
export const HOOK_FAIL_OPEN_REASONS = [
  'session-start-threw',
  'user-prompt-submit-threw',
  'pre-tool-use-threw',
  'post-tool-use-threw',
  'message-display-threw',
  'stop-threw',
  'pre-model-switch-threw',
  'post-model-switch-threw',
  /** A mod helper process gave no answer, so the mod passed its input on unchanged. */
  'mod-helper-threw',
  /** A fault in the session account handling, which the hook goes on without. */
  'account-check',
  /** Part of a tool's output was passed on without a scan. */
  'response-unscanned',
  /** Part of a prompt or of a tool call's arguments was passed on without a scan. */
  'input-unscanned',
  /**
   * Content went on after a scan without one or more pulled or custom-pack rules,
   * because they could not be time-checked or their scan was cut short. A rule with
   * a stored quarantine is not counted: `aka detections` shows it.
   */
  'rules-skipped',
  /** The hook server answered with no opinion because a hook ran out of time. */
  'server-timeout',
] as const;

export type HookFailOpenReason = (typeof HOOK_FAIL_OPEN_REASONS)[number];

/**
 * The reason a process was handed as text, or nothing when the text is missing
 * or is not exactly a name on the list. It gives back the list's own string.
 */
export function parseHookFailOpenReason(value: unknown): HookFailOpenReason | undefined {
  return HOOK_FAIL_OPEN_REASONS.find((reason) => reason === value);
}

/** How often each reason was counted. A reason never counted is absent. */
export type HookFailOpenCounts = Partial<Record<HookFailOpenReason, number>>;

/**
 * Counts and a clock, and nothing else — no error text. The catch this is
 * written from has the error in hand, and an error's message can carry a path,
 * a payload fragment or a header echo; the way to be certain none of that
 * reaches a rendered status line is never to write it down.
 */
export interface HookFailOpens {
  /**
   * Fail-opens recorded on this machine: throws that escaped a hook's main(),
   * plus partial scans that let content through unscanned (the response-scan
   * deadline cut and the response size bound), hook server timeouts, mod helpers
   * that gave no answer, and faults in the session account handling. Not only
   * exits — a partial scan is counted on the success path, by a hook that goes on
   * to emit its result.
   */
  failOpens: number;
  /** When the most recent one happened, epoch millis on the local clock. */
  lastAtMs: number;
  /**
   * The fail-opens by reason. They can add up to less than `failOpens`: a
   * caller may give no reason, a tally can predate them, and an older plugin that
   * writes the file drops the names it does not know, while the total stays right.
   * Absent when none is recorded.
   */
  reasons?: HookFailOpenCounts;
}

export function hookFailOpensPath(dataDir: string): string {
  return join(dataDir, HOOK_FAIL_OPENS_FILENAME);
}

/**
 * Count one fail-open: an escaped throw or a partial scan.
 *
 * READ-MODIFY-WRITE with no lock, and that is a known imprecision rather than
 * an oversight: two hooks can fail open at once and lose an increment, exactly
 * as the forward drop tally can. The renderer says "at least" for that reason.
 * A lock would be the wrong trade on an exit path that must stay as short as
 * possible and must never fail.
 *
 * NEVER THROWS. It is called from inside a fail-open catch, where a throw would
 * escape as an uncaught exception and turn a silent allow into a non-zero exit
 * — the one outcome that catch exists to prevent. The partial-scan call sits on
 * the success path instead, where a throw would cost the hook the verdict it
 * did reach on the content it scanned.
 *
 * SYNCHRONOUS, and nothing can interrupt it: each call is a short run of
 * blocking filesystem work, and it creates the data dir when a machine has none
 * yet, as the success path would have. A wedged home — a hard NFS mount, an
 * unresponsive network drive — therefore stalls the exit until the host gives
 * up. Where the host reads a silent or timed-out hook as "no opinion", that is
 * a stall inside a catch whose scan was already skipped. Where the host reads
 * silence or a timeout as a DENY, the same stall is a denial, so this must not
 * sit unbounded on that host's exit path.
 */
export function recordHookFailOpen(
  dataDir: string,
  nowMs: number,
  reason?: HookFailOpenReason,
): void {
  try {
    ensureDataDirSync(dataDir);
    const previous = readHookFailOpens(dataDir);
    const reasons: HookFailOpenCounts = { ...previous?.reasons };
    if (reason !== undefined) reasons[reason] = addOne(reasons[reason]);
    const next: HookFailOpens = {
      // Saturates at the largest count the reader accepts: one past it would
      // read back as nothing recorded and restart the tally from one.
      failOpens: addOne(previous?.failOpens),
      lastAtMs: nowMs,
      ...(Object.keys(reasons).length > 0 ? { reasons } : {}),
    };
    writeOwnerOnlyFileSync(hookFailOpensPath(dataDir), `${JSON.stringify(next)}\n`);
  } catch {
    // Best-effort bookkeeping; a fail-open that cannot be counted is still a fail-open.
  }
}

/**
 * The tally, or `null` when there is none or it cannot be read.
 *
 * Validated rather than trusted: these values are rendered, and a hand-edited
 * or truncated file must read as "nothing recorded" rather than put an
 * arbitrary value into the status block — so both fields must be positive safe
 * integers, which refuses a fraction, a count past 2^53 and a clock at or
 * before the epoch as well as anything non-numeric. A corrupt tally restarts
 * from one on the next exit rather than refusing to count.
 *
 * Of the reasons, only the names on the list with a positive safe integer are
 * kept; anything else is dropped and leaves the total as it is.
 */
export function readHookFailOpens(dataDir: string): HookFailOpens | null {
  try {
    const parsed: unknown = JSON.parse(readFileSync(hookFailOpensPath(dataDir), 'utf8'));
    if (typeof parsed !== 'object' || parsed === null) return null;
    const record = parsed as { failOpens?: unknown; lastAtMs?: unknown; reasons?: unknown };
    if (!isPositiveSafeInteger(record.failOpens)) return null;
    if (!isPositiveSafeInteger(record.lastAtMs)) return null;
    const reasons = parseReasons(record.reasons);
    return {
      failOpens: record.failOpens,
      lastAtMs: record.lastAtMs,
      ...(Object.keys(reasons).length > 0 ? { reasons } : {}),
    };
  } catch {
    return null;
  }
}

function parseReasons(value: unknown): HookFailOpenCounts {
  const counts: HookFailOpenCounts = {};
  if (typeof value !== 'object' || value === null) return counts;
  for (const reason of HOOK_FAIL_OPEN_REASONS) {
    const count = (value as Partial<Record<HookFailOpenReason, unknown>>)[reason];
    if (isPositiveSafeInteger(count)) counts[reason] = count;
  }
  return counts;
}

function addOne(count = 0): number {
  return Math.min(count + 1, Number.MAX_SAFE_INTEGER);
}

function isPositiveSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}
