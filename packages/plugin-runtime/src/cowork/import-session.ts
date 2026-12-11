import { closeSync, openSync, readSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

import type { DataGateway, PluginRuntime, SessionCommand } from '@akasecurity/plugin-sdk';
import {
  headLogMemo,
  providerFromModelId,
  resolveInventoryContext,
  resolveRepoNwo,
  scanText,
  scopeKeyMemo,
  sessionCommitEvents,
  sessionRootScopeKey,
  toolCallScopeKey,
  withBilling,
} from '@akasecurity/plugin-sdk';
import type {
  AssistantUsageRecord,
  ToolCallRecord,
  UsageRecord,
} from '@akasecurity/plugin-sdk/claude-transcript';
import {
  isShellTool,
  llmCallAttributes,
  parseTranscript,
  parseTranscriptToolCalls,
  parseTranscriptUsage,
  readTail,
  toolCallInput,
} from '@akasecurity/plugin-sdk/claude-transcript';
import type { AuditEventInput, LlmCallInput, ToolCallInput } from '@akasecurity/schema';
import {
  COWORK_GRANTS_ATTRIBUTE,
  CoworkGrants,
  harnessFromTool,
  SOURCE_TOOL,
} from '@akasecurity/schema';

import { stampScopeKey } from '../account-scope.ts';
import type { CoworkAuditInit } from './audit-init.ts';
import { parseAuditInit } from './audit-init.ts';
import type { CoworkCursor } from './cursor.ts';
import { readCoworkCursor, writeCoworkCursor } from './cursor.ts';
import type { CoworkSessionFiles } from './discover.ts';
import { isWithin, toHostPath } from './paths.ts';
import type { CoworkSessionMeta } from './session-meta.ts';
import { readCoworkSessionMeta } from './session-meta.ts';

/** What importing one Cowork session wrote. */
export interface CoworkSessionResult {
  toolCalls: number;
  llmCalls: number;
  messagesScanned: number;
  /** Findings on the tool calls and messages written. */
  findings: number;
  grantsUpdated: boolean;
  /** True when the session could not be read or a write failed; its cursor is unchanged. */
  failed: boolean;
  /**
   * True when the cursor stopped before a recent tool call that has no result
   * yet, so a later run reads it again.
   */
  held: boolean;
}

export interface CoworkImportDeps {
  gateway: DataGateway;
  runtime: PluginRuntime;
  dataDir: string;
  /**
   * Where Cowork keeps its sessions. A working directory inside it is not
   * recorded, and a tool-call target naming it is redacted.
   */
  coworkRoot: string;
  /** Installed pack version per rule id, so a finding cites the version that fired. */
  ruleVersions?: Record<string, string> | undefined;
  /** Clock for the grants' `observedAt` and the age of a tool call without a result. */
  now?: (() => number) | undefined;
  /** Restamps the import's lock; called as the session is read and written. */
  renew?: (() => void) | undefined;
}

const HARNESS_INTERFACE = 'cowork';

// An absolute path with no `.git` above it, used when the session names no host
// working directory, so no project is resolved.
const NO_PROJECT_CWD = '/nonexistent/aka-cowork/no-project';

// Cowork's workspace tools are its shell and fetch tools.
const COWORK_TOOLS = { cowork: true } as const;

// How long a tool call with no result yet is waited for. An older one is
// written without its result, and stays so: a result read on a later pass
// names a call that pass does not issue, so the row is never enriched.
const PENDING_TOOL_CALL_MS = 60 * 60 * 1000;

// The longest audit line read back for the session's setup.
const MAX_INIT_LINE_BYTES = 4 * 1024 * 1024;

const EMPTY: CoworkSessionResult = {
  toolCalls: 0,
  llmCalls: 0,
  messagesScanned: 0,
  findings: 0,
  grantsUpdated: false,
  failed: false,
  held: false,
};

/**
 * Imports what one Cowork session appended since its cursor: the session root
 * (with its grants), an `llm_call` per billed reply, a `tool_call` per tool
 * use with its target masked and scanned, commits made by its shell commands,
 * and a capture of every message that carries a finding. Every row is keyed
 * by the session's `local_<id>` and written idempotently. The cursor advances
 * only after every write succeeded. Cowork's own files are only read. `known`
 * is the session record when the caller has already read it.
 */
export async function importCoworkSession(
  deps: CoworkImportDeps,
  files: CoworkSessionFiles,
  known?: CoworkSessionMeta,
): Promise<CoworkSessionResult> {
  const meta = known ?? readCoworkSessionMeta(files.metaPath);
  if (meta === undefined) return { ...EMPTY, failed: true };
  const sessionId = files.localId;
  const cursor = readCoworkCursor(deps.dataDir, sessionId);

  const renew = deps.renew ?? (() => undefined);
  const audit = readAudit(files.auditPath, cursor);
  renew();
  const now = deps.now ?? Date.now;
  const read =
    files.transcriptPath === undefined
      ? { chunk: '', nextOffset: cursor.transcriptOffset, from: cursor.transcriptOffset }
      : readTail(files.transcriptPath, cursor.transcriptOffset);
  const transcript = holdPendingToolCall(read, now());
  const seedPromptId =
    transcript.from === cursor.transcriptOffset ? cursor.lastPromptId : undefined;

  const usage = parseTranscriptUsage(transcript.chunk, 0, undefined, {
    keyUserTurns: true,
    seedPromptId,
  });
  const toolCalls = toolCallsOf(read.chunk, transcript);
  const messages = parseTranscript(transcript.chunk, 0, Infinity, files.transcriptPath ?? '');

  let lastPromptId = seedPromptId;
  for (const r of usage) if (r.kind === 'user') lastPromptId = r.promptId;

  const host = (path: string | undefined): string | undefined =>
    path === undefined ? undefined : toHostPath(path, meta);
  const scopeKeyOf = scopeKeyMemo();
  const stamp = (repoKey: string | undefined): string | undefined =>
    stampScopeKey(deps.gateway, repoKey);

  const result: CoworkSessionResult = { ...EMPTY, held: transcript.held };
  renew();
  try {
    const assistants = usage.filter((r): r is AssistantUsageRecord => r.kind === 'assistant');
    const provider = await writeRoot(
      deps.gateway,
      sessionId,
      meta,
      audit.init,
      assistants,
      stamp,
      deps.coworkRoot,
    );

    result.llmCalls = await writeLlmCalls(
      deps.gateway,
      sessionId,
      usage,
      assistants,
      provider,
      seedPromptId,
      (cwd) => stamp(scopeKeyOf(host(cwd))),
    );

    const ruleVersions = deps.ruleVersions ?? (await policyRuleVersions(deps.gateway));
    const calls = buildToolCalls(
      sessionId,
      toolCalls.map((tc) => withCoworkTarget(tc, deps.coworkRoot, sessionDirOf(files))),
      usage,
      seedPromptId,
      ruleVersions,
      (tc) => stamp(hostCallKey(tc, host, scopeKeyOf)),
    );
    if (calls.length > 0) await deps.gateway.recordToolCalls(calls);
    result.toolCalls = calls.length;
    for (const call of calls) result.findings += call.inspections.length;

    const commits = commitEvents(sessionId, toolCalls, host, (cwd) => stamp(scopeKeyOf(cwd)));
    if (commits.length > 0) {
      if (deps.gateway.recordAuditEvents) await deps.gateway.recordAuditEvents(commits);
      else for (const event of commits) await deps.gateway.recordAuditEvent(event);
    }

    for (const message of messages) {
      renew();
      const scopeKey = stamp(scopeKeyOf(host(message.cwd)));
      const captured = await deps.runtime.capture(
        {
          kind: message.kind,
          sourceTool: SOURCE_TOOL.ClaudeDesktop,
          text: redactCoworkText(message.text, deps.coworkRoot, sessionDirOf(files)),
          occurredAt: message.occurredAt,
          metadata: { sessionId },
          ...(scopeKey !== undefined ? { scopeKey } : {}),
        },
        { persist: 'with-findings' },
      );
      result.messagesScanned += 1;
      result.findings += captured.findings.length;
    }

    if (deps.gateway.mergeSessionAttributes !== undefined) {
      const grants = CoworkGrants.parse(buildGrants(meta, audit.init, now()));
      await deps.gateway.mergeSessionAttributes(sessionId, { [COWORK_GRANTS_ATTRIBUTE]: grants });
      result.grantsUpdated = true;
    }
  } catch {
    return { ...EMPTY, failed: true };
  }

  writeCoworkCursor(deps.dataDir, sessionId, {
    transcriptOffset: transcript.nextOffset,
    auditOffset: audit.nextOffset,
    lastPromptId,
    auditInitOffset: audit.initOffset,
  });
  return result;
}

// ─── transcript ───

interface TranscriptRead {
  chunk: string;
  nextOffset: number;
  from: number;
  /** True when the chunk stops before a tool call still waiting for its result. */
  held: boolean;
}

// The read cut before the first line holding a `tool_use` that has no
// `tool_result` in the read and is newer than PENDING_TOOL_CALL_MS before
// `nowMs`. An older unanswered call is taken as abandoned and kept, and so is
// one stamped more than PENDING_TOOL_CALL_MS after `nowMs`.
function holdPendingToolCall(
  read: { chunk: string; nextOffset: number; from: number },
  nowMs: number,
): TranscriptRead {
  const lines: { at: number; bytes: number; useIds: string[]; time: number }[] = [];
  const answered = new Set<string>();
  let at = 0;
  let bytes = 0;
  for (const line of read.chunk.split('\n')) {
    const entry = { at, bytes, useIds: [] as string[], time: Number.NaN };
    if (line.includes('"tool_use"') || line.includes('"tool_result"')) {
      const blocks = contentBlocks(line);
      if (blocks !== undefined) {
        entry.time = Date.parse(blocks.timestamp ?? '');
        for (const block of blocks.content) {
          if (block.type === 'tool_use' && typeof block.id === 'string') {
            entry.useIds.push(block.id);
          } else if (block.type === 'tool_result' && typeof block.tool_use_id === 'string') {
            answered.add(block.tool_use_id);
          }
        }
      }
    }
    lines.push(entry);
    at += line.length + 1;
    bytes += Buffer.byteLength(line) + 1;
  }
  const since = nowMs - PENDING_TOOL_CALL_MS;
  const until = nowMs + PENDING_TOOL_CALL_MS;
  // A line whose timestamp does not parse has a NaN time and never holds.
  const pending = lines.find(
    (l) => l.time > since && l.time <= until && l.useIds.some((id) => !answered.has(id)),
  );
  if (pending === undefined) return { ...read, held: false };
  return {
    chunk: read.chunk.slice(0, pending.at),
    nextOffset: read.from + pending.bytes,
    from: read.from,
    held: true,
  };
}

// The content blocks and timestamp of one transcript line, or undefined when
// it is not a JSON record with a content array.
function contentBlocks(
  line: string,
): { timestamp: string | undefined; content: Record<string, unknown>[] } | undefined {
  try {
    const rec: unknown = JSON.parse(line);
    if (typeof rec !== 'object' || rec === null) return undefined;
    const { timestamp, message } = rec as Record<string, unknown>;
    if (typeof message !== 'object' || message === null) return undefined;
    const content = (message as Record<string, unknown>).content;
    if (!Array.isArray(content)) return undefined;
    return {
      timestamp: typeof timestamp === 'string' ? timestamp : undefined,
      content: content.filter(
        (b): b is Record<string, unknown> => typeof b === 'object' && b !== null,
      ),
    };
  } catch {
    return undefined;
  }
}

// The tool calls issued in the kept chunk, each with the result found anywhere
// in the whole read, so a call answered after a held one keeps its result.
function toolCallsOf(whole: string, kept: TranscriptRead): ToolCallRecord[] {
  if (!kept.held) return parseTranscriptToolCalls(kept.chunk, 0, COWORK_TOOLS);
  const issued = new Set(
    parseTranscriptToolCalls(kept.chunk, 0, COWORK_TOOLS).map((tc) => tc.toolUseId),
  );
  return parseTranscriptToolCalls(whole, 0, COWORK_TOOLS).filter((tc) => issued.has(tc.toolUseId));
}

// ─── audit log ───

interface AuditRead {
  init: CoworkAuditInit | undefined;
  initOffset: number | undefined;
  nextOffset: number;
}

// The latest `system/init` record of a chunk, with its byte offset in the file.
function lastInitIn(
  chunk: string,
  base: number,
): { init: CoworkAuditInit; offset: number } | undefined {
  let found: { init: CoworkAuditInit; offset: number } | undefined;
  let pos = base;
  for (const line of chunk.split('\n')) {
    if (line.includes('"init"')) {
      const init = parseAuditInit(line);
      if (init !== undefined) found = { init, offset: pos };
    }
    pos += Buffer.byteLength(line) + 1;
  }
  return found;
}

// Reads the audit log's new tail and the session setup it last recorded: from
// the tail when it holds an init record, else from the line at the stored init
// offset. When that line is no longer an init record the log was replaced, and
// it is read again from the top.
function readAudit(path: string | undefined, cursor: CoworkCursor): AuditRead {
  if (path === undefined) {
    return { init: undefined, initOffset: undefined, nextOffset: cursor.auditOffset };
  }
  const tail = readTail(path, cursor.auditOffset);
  const inTail = lastInitIn(tail.chunk, tail.from);
  if (inTail !== undefined) {
    return { init: inTail.init, initOffset: inTail.offset, nextOffset: tail.nextOffset };
  }
  const stored = tail.from === cursor.auditOffset ? cursor.auditInitOffset : undefined;
  if (stored !== undefined) {
    const line = readLineAt(path, stored);
    const init = line === undefined ? undefined : parseAuditInit(line);
    if (init !== undefined) return { init, initOffset: stored, nextOffset: tail.nextOffset };
  }
  if (tail.from === 0)
    return { init: undefined, initOffset: undefined, nextOffset: tail.nextOffset };
  const whole = readTail(path, 0);
  const found = lastInitIn(whole.chunk, 0);
  return { init: found?.init, initOffset: found?.offset, nextOffset: whole.nextOffset };
}

// One line of a file starting at `offset`, without its newline; undefined when
// it cannot be read, is unfinished, or is longer than MAX_INIT_LINE_BYTES.
function readLineAt(path: string, offset: number): string | undefined {
  let fd: number;
  try {
    fd = openSync(path, 'r');
  } catch {
    return undefined;
  }
  try {
    const parts: Buffer[] = [];
    let total = 0;
    const buf = Buffer.allocUnsafe(64 * 1024);
    while (total < MAX_INIT_LINE_BYTES) {
      const n = readSync(fd, buf, 0, buf.length, offset + total);
      if (n === 0) return undefined;
      const slice = buf.subarray(0, n);
      const nl = slice.indexOf(0x0a);
      if (nl !== -1) {
        parts.push(Buffer.from(slice.subarray(0, nl)));
        return Buffer.concat(parts).toString('utf8');
      }
      parts.push(Buffer.from(slice));
      total += n;
    }
    return undefined;
  } catch {
    return undefined;
  } finally {
    try {
      closeSync(fd);
    } catch {
      // Already closed.
    }
  }
}

// ─── rows ───

// Ensures inventory and the session root, then returns the provider the root
// holds (the first root written wins).
async function writeRoot(
  gateway: DataGateway,
  sessionId: string,
  meta: CoworkSessionMeta,
  init: CoworkAuditInit | undefined,
  assistants: readonly AssistantUsageRecord[],
  stamp: (repoKey: string | undefined) => string | undefined,
  sessionsRoot: string,
): Promise<string> {
  const first = assistants[0];
  const cwd = meta.cwd === undefined ? undefined : toHostPath(meta.cwd, meta);
  const version = init?.claudeCodeVersion ?? first?.version;
  const ctx = resolveInventoryContext({
    cwd: cwd ?? NO_PROJECT_CWD,
    tool: SOURCE_TOOL.ClaudeDesktop,
    harnessVersion: version,
    harnessInterface: HARNESS_INTERFACE,
  });
  const resolved = await gateway.ensureInventory(ctx);
  const heuristic = providerFromModelId(meta.model ?? first?.model ?? '');

  const attributes: Record<string, unknown> = {};
  const osVersion = ctx.host?.attributes.os_version;
  if (typeof osVersion === 'string') attributes.os_version = osVersion;
  if (version !== undefined) {
    attributes.harness_version = version;
    attributes.version = version;
  }
  attributes.provider = heuristic;
  attributes.harness = harnessFromTool(SOURCE_TOOL.ClaudeDesktop);
  if (meta.cliSessionId !== undefined) attributes.cli_session_id = meta.cliSessionId;
  if (cwd !== undefined && !isUnder(sessionsRoot, cwd)) attributes.cwd = cwd;
  const hostName = ctx.host?.attributes.host_name;
  if (typeof hostName === 'string') attributes.host = hostName;
  if (ctx.project) attributes.project = ctx.project.name;
  const nwo = cwd === undefined ? undefined : resolveRepoNwo(cwd);
  if (nwo !== undefined) attributes.repo = nwo;
  const scopeKey = stamp(sessionRootScopeKey(cwd));
  if (scopeKey !== undefined) attributes.scope_key = scopeKey;

  const root: AuditEventInput = {
    id: sessionId,
    eventType: 'session',
    startedAt: rootStartedAt(meta, first),
    attributes,
  };
  if (resolved.hostId) root.hostId = resolved.hostId;
  if (resolved.harnessId) root.harnessId = resolved.harnessId;
  if (resolved.sourceProjectId) root.sourceProjectId = resolved.sourceProjectId;
  await gateway.recordAuditEvent(root);
  return (await gateway.readSessionProvider(sessionId)) ?? heuristic;
}

function rootStartedAt(meta: CoworkSessionMeta, first: AssistantUsageRecord | undefined): string {
  if (meta.createdAt !== undefined) {
    const at = new Date(meta.createdAt);
    if (Number.isFinite(at.getTime())) return at.toISOString();
  }
  return first?.occurredAt ?? new Date().toISOString();
}

// The run key of a reply or tool call: the prompt id of its parent user
// record (its uuid when the record carries none), else the prompt carried
// from an earlier pass.
function runKeyOf(
  usage: readonly UsageRecord[],
  seedPromptId: string | undefined,
): (parentUuid: string | undefined) => string | undefined {
  const promptIdByUuid = new Map<string, string>();
  for (const r of usage) if (r.kind === 'user') promptIdByUuid.set(r.uuid, r.promptId);
  return (parentUuid) =>
    (parentUuid === undefined ? undefined : promptIdByUuid.get(parentUuid)) ?? seedPromptId;
}

async function writeLlmCalls(
  gateway: DataGateway,
  sessionId: string,
  usage: readonly UsageRecord[],
  assistants: readonly AssistantUsageRecord[],
  provider: string,
  seedPromptId: string | undefined,
  keyOf: (cwd: string | undefined) => string | undefined,
): Promise<number> {
  if (assistants.length === 0) return 0;
  const runKey = runKeyOf(usage, seedPromptId);
  const billing = (await gateway.readSessionBilling?.(sessionId)) ?? {};
  const inputs: LlmCallInput[] = assistants.map((rec) => ({
    sessionId,
    messageId: rec.messageId,
    parentId: sessionId,
    rootSessionId: sessionId,
    startedAt: rec.occurredAt,
    attributes: withBilling(
      llmCallAttributes(rec, provider, runKey(rec.parentUuid), keyOf(rec.cwd)),
      billing,
    ),
  }));
  await gateway.recordLlmCalls(inputs);
  return inputs.length;
}

async function policyRuleVersions(
  gateway: DataGateway,
): Promise<Record<string, string> | undefined> {
  try {
    return (await gateway.getPolicyBundle()).ruleVersions;
  } catch {
    return undefined;
  }
}

// A tool call's scope key from host paths only: a call naming any location
// that is not a host path, or running from a directory that is not one, gets
// no key from it.
function hostCallKey(
  tc: ToolCallRecord,
  host: (path: string | undefined) => string | undefined,
  scopeKeyOf: (cwd: string | undefined) => string | undefined,
): string | undefined {
  const named = [...(tc.filePaths ?? []), ...(tc.searchRoot === undefined ? [] : [tc.searchRoot])];
  if (named.some((path) => host(path) === undefined)) return undefined;
  return toolCallScopeKey(
    {
      cwd: host(tc.cwd),
      // Every named path is a host path here, which toHostPath returns unchanged.
      filePaths: tc.filePaths,
      searchRoot: host(tc.searchRoot),
      keyless: tc.keyless,
    },
    scopeKeyOf,
  );
}

function buildToolCalls(
  sessionId: string,
  toolCalls: readonly ToolCallRecord[],
  usage: readonly UsageRecord[],
  seedPromptId: string | undefined,
  ruleVersions: Record<string, string> | undefined,
  keyOf: (tc: ToolCallRecord) => string | undefined,
): ToolCallInput[] {
  const runKey = runKeyOf(usage, seedPromptId);
  return toolCalls.map((tc) =>
    toolCallInput(sessionId, tc, {
      runKey: runKey(tc.parentUuid),
      scopeKey: keyOf(tc),
      ruleVersions,
    }),
  );
}

// The directory Cowork keeps one session's files in, beside its record.
function sessionDirOf(files: CoworkSessionFiles): string {
  return join(dirname(files.metaPath), files.localId);
}

// A tool call whose target, whatever its shape (a path, a shell command, a
// tool's whole input as JSON), names no Cowork location: each spelling of the
// session's own directory becomes `.`, and the target is dropped when it still
// names the Cowork root or the account directories above the session. Matched
// without regard to case, as the default macOS filesystem resolves paths. A
// dropped target is not scanned, so that call records no detections. A sibling
// session named relative to this one (`../local_x`) is kept as written: it
// carries no account id.
function withCoworkTarget(tc: ToolCallRecord, root: string, sessionDir: string): ToolCallRecord {
  if (tc.target === undefined) return tc;
  return { ...tc, target: redactCoworkPaths(tc.target, root, sessionDir) };
}

// `text` with every occurrence of `sessionDir` rewritten to `.` (`./` before
// a separator), or undefined when what remains still names `root` or one of
// the directories between it and `sessionDir`.
function redactCoworkPaths(text: string, root: string, sessionDir: string): string | undefined {
  const rewritten = relativiseSessionDir(text, sessionDir);
  const lower = rewritten.toLowerCase();
  const named = coworkNames(root, sessionDir).map((part) => part.toLowerCase());
  return named.some((part) => lower.includes(part)) ? undefined : rewritten;
}

// What a captured message names in place of a Cowork root, org or user directory.
const COWORK_PATH_PLACEHOLDER = '<cowork>';

// A captured message's text with no Cowork location in it: each spelling of
// the session's own directory becomes `.` as in a target, and every remaining
// occurrence of the Cowork root or of an account directory between it and the
// session becomes COWORK_PATH_PLACEHOLDER. Unlike a target, the message is
// always kept, since its text is what a finding on it is about.
function redactCoworkText(text: string, root: string, sessionDir: string): string {
  let rewritten = relativiseSessionDir(text, sessionDir);
  for (const part of coworkNames(root, sessionDir)) {
    rewritten = rewritten.replace(new RegExp(escapeRegExp(part), 'gi'), COWORK_PATH_PLACEHOLDER);
  }
  return rewritten;
}

// `text` with every occurrence of `sessionDir` rewritten to `.` (`./` before a
// separator), matched without regard to case.
function relativiseSessionDir(text: string, sessionDir: string): string {
  const dir = resolve(sessionDir);
  const own = new RegExp(`${escapeRegExp(dir)}(?:[\\\\/]|(?![\\w.-]))`, 'gi');
  return text.replace(own, (match) => (match.length > dir.length ? './' : '.'));
}

// The Cowork root, then each account directory between it and `sessionDir`.
function coworkNames(root: string, sessionDir: string): string[] {
  const account = relative(resolve(root), dirname(resolve(sessionDir)))
    .split(/[\\/]/)
    .filter((segment) => segment !== '' && segment !== '..');
  return [resolve(root), ...account];
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// The commits the session's shell commands made, read from each command's
// host checkout. A command run from a path that is not a host path is skipped.
function commitEvents(
  sessionId: string,
  toolCalls: readonly ToolCallRecord[],
  host: (path: string | undefined) => string | undefined,
  keyOf: (cwd: string | undefined) => string | undefined,
): AuditEventInput[] {
  try {
    const commands: SessionCommand[] = [];
    for (const tc of toolCalls) {
      if (!isShellTool(tc.toolName, COWORK_TOOLS)) continue;
      const cwd = host(tc.cwd);
      if (cwd === undefined) continue;
      commands.push({
        cwd,
        occurredAt: tc.occurredAt,
        completedAt: tc.completedAt,
        command: tc.target,
        isError: tc.isError,
        scopeKey: keyOf(cwd),
      });
    }
    return commands.length === 0 ? [] : sessionCommitEvents(sessionId, commands, headLogMemo());
  } catch {
    return [];
  }
}

// Whether `path` equals or sits inside `dir`, compared without regard to case.
function isUnder(dir: string, path: string): boolean {
  return isWithin(dir.toLowerCase(), path.toLowerCase());
}

// A connector URL as stored: credentials, query and fragment dropped, then
// masked like a tool-call target. An unparseable URL is masked as it stands.
function maskedConnectorUrl(url: string): string {
  try {
    const parsed = new URL(url);
    parsed.username = '';
    parsed.password = '';
    parsed.search = '';
    parsed.hash = '';
    return scanText(parsed.toString()).masked;
  } catch {
    return scanText(url).masked;
  }
}

// The session's grants: named fields of its session record and audit init.
function buildGrants(
  meta: CoworkSessionMeta,
  init: CoworkAuditInit | undefined,
  now: number,
): CoworkGrants {
  const grants: CoworkGrants = {
    folders: [...meta.folders],
    connectors: meta.connectors.map((c) =>
      c.url === undefined ? { name: c.name } : { name: c.name, url: maskedConnectorUrl(c.url) },
    ),
    allowedDomains: [...meta.allowedDomains],
    tools: [...(init?.tools ?? [])],
    mcpServers: [...(init?.mcpServers ?? [])],
    plugins: [...(init?.plugins ?? [])],
    observedAt: new Date(now).toISOString(),
  };
  if (meta.model !== undefined) grants.model = meta.model;
  if (meta.title !== undefined) grants.title = meta.title;
  if (init?.permissionMode !== undefined) grants.permissionMode = init.permissionMode;
  return grants;
}
