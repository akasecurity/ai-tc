// Claude Code transcript walkers: read the host's `~/.claude/projects/*/*.jsonl`
// session logs from disk and feed each file to the shared parser in
// `@akasecurity/plugin-sdk/claude-transcript`, whose symbols are re-exported here.
import { readdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

import type {
  ScannedMessage,
  ToolCallRecord,
  UsageRecord,
} from '@akasecurity/plugin-sdk/claude-transcript';
import {
  parseTranscript,
  parseTranscriptToolCalls,
  parseTranscriptUsage,
} from '@akasecurity/plugin-sdk/claude-transcript';

export type {
  AssistantUsageRecord,
  ScannedMessage,
  ToolCallRecord,
  TranscriptUsage,
  UsageAccountTrace,
  UsageRecord,
  UserPromptRecord,
} from '@akasecurity/plugin-sdk/claude-transcript';
export {
  accountTrace,
  isShellTool,
  parseTranscript,
  parseTranscriptToolCalls,
  parseTranscriptUsage,
} from '@akasecurity/plugin-sdk/claude-transcript';

// Where Claude Code writes its per-project, per-session transcripts. `home`
// overrides the OS home root; it is supplied only by the journey harness/tests to
// scan a throwaway ~/.claude in isolation — no production call site passes it, so
// every real run falls back to the OS home.
export function transcriptsDir(home?: string): string {
  return join(home ?? homedir(), '.claude', 'projects');
}

const DAY_MS = 24 * 60 * 60 * 1000;

export interface HistoryWalkOptions {
  dir?: string; // override the transcripts root (tests)
  windowDays?: number; // retention window; default 30
  now?: number; // clock injection (tests); default Date.now()
  // Self-contamination guard (secret-scan path only). Both are OFF by default, so
  // a normal user's full pre-install history is still scanned; they engage only
  // for AKA's OWN setup session.
  excludeSessionId?: string; // skip the *.jsonl whose basename is this session id
  beforeMs?: number; // setup-start upper bound: drop messages at/after this ms
}

// Shared fail-open file walk: yield each project transcript's full contents exactly
// once (projects → *.jsonl → readFileSync), skipping any unreadable root, project
// dir, or file so one bad file can't abort the sweep. Reads one file at a time to
// bound memory. The record walkers below each layer their own parser on top; the
// time window is applied inside those parsers, not here.
//
// `excludeSessionId`, when set, skips the transcript whose basename is that session
// id (Claude Code names each file `<sessionId>.jsonl`) — the guard that keeps AKA's
// own setup session out of the scan. An id-only match (never file contents), so a
// normal user's history is unaffected.
function* iterateFileContents(
  dir: string,
  excludeSessionId?: string,
): Generator<{ content: string; filePath: string }> {
  let projects: string[];
  try {
    projects = readdirSync(dir, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name);
  } catch {
    return; // no transcripts dir → nothing to walk
  }

  for (const project of projects) {
    const projectDir = join(dir, project);
    let files: string[];
    try {
      files = readdirSync(projectDir).filter((name) => name.endsWith('.jsonl'));
    } catch {
      continue;
    }
    for (const file of files) {
      // Skip AKA's own session: the file basename (minus `.jsonl`) IS the session id.
      if (excludeSessionId !== undefined && file.slice(0, -'.jsonl'.length) === excludeSessionId)
        continue;
      const filePath = join(projectDir, file);
      let content: string;
      try {
        content = readFileSync(filePath, 'utf8');
      } catch {
        continue;
      }
      yield { content, filePath };
    }
  }
}

// The retention-window lower bound (ms) shared by every walker: records older than
// `windowDays` (default 30) are dropped inside the parser.
function windowStartMs(opts: Pick<HistoryWalkOptions, 'windowDays' | 'now'>): number {
  const windowDays = opts.windowDays ?? 30;
  return (opts.now ?? Date.now()) - windowDays * DAY_MS;
}

// Lazily walk every project's transcripts under the root and yield each
// scannable message from the last `windowDays`. Fully best-effort: an
// unreadable root, project dir, or file is skipped so a single bad file can't
// abort the onboarding scan. Reads one file at a time to bound memory.
export function* iterateHistory(opts: HistoryWalkOptions = {}): Generator<ScannedMessage> {
  const sinceMs = windowStartMs(opts);
  const beforeMs = opts.beforeMs ?? Infinity;
  for (const { content, filePath } of iterateFileContents(
    opts.dir ?? transcriptsDir(),
    opts.excludeSessionId,
  ))
    yield* parseTranscript(content, sinceMs, beforeMs, filePath);
}

// Lazily walk every project's transcripts under the root and yield each
// usage-relevant record (assistant token rows + user prompt/run-key rows) for the
// token reconciler. Same best-effort fail-open walk as `iterateHistory` — an
// unreadable root, project dir, or file is skipped, and one file is read at a time
// to bound memory. Bounded to the retention window (`windowDays`, default 30) just
// like `iterateHistory`: idempotency keeps a re-read safe, but an UNBOUNDED sweep
// would re-parse a heavy user's entire history on every /aka:setup, so the window is
// threaded into the parser rather than left to the caller.
export function* iterateUsage(
  opts: Pick<HistoryWalkOptions, 'dir' | 'windowDays' | 'now'> = {},
): Generator<UsageRecord> {
  const sinceMs = windowStartMs(opts);
  for (const { content } of iterateFileContents(opts.dir ?? transcriptsDir()))
    yield* parseTranscriptUsage(content, sinceMs);
}

// One walk feeding BOTH the usage and tool-I/O reconcilers: per transcript file, parse
// its usage records and its tool-call records together so `reconcileHistory` reads a
// heavy history from disk once, not twice. Each file's two record sets are yielded as a
// pair; the caller groups each set by session independently.
export function* iterateUsageAndToolCalls(
  opts: Pick<HistoryWalkOptions, 'dir' | 'windowDays' | 'now'> = {},
): Generator<{ usage: UsageRecord[]; toolCalls: ToolCallRecord[] }> {
  const sinceMs = windowStartMs(opts);
  for (const { content } of iterateFileContents(opts.dir ?? transcriptsDir())) {
    yield {
      usage: parseTranscriptUsage(content, sinceMs),
      toolCalls: parseTranscriptToolCalls(content, sinceMs),
    };
  }
}
