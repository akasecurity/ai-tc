import { closeSync, openSync, readSync } from 'node:fs';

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
  truncateTarget,
  withBilling,
} from '@akasecurity/plugin-sdk';
import type {
  AssistantUsageRecord,
  ToolCallRecord,
  UsageRecord,
} from '@akasecurity/plugin-sdk/claude-transcript';
import {
  isShellTool,
  parseTranscript,
  parseTranscriptToolCalls,
  parseTranscriptUsage,
  readTail,
} from '@akasecurity/plugin-sdk/claude-transcript';
import type {
  AuditEventInput,
  LlmCallAttributes,
  LlmCallInput,
  ToolCallAttributes,
  ToolCallInput,
  ToolCallInspectionInput,
} from '@akasecurity/schema';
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
import { toHostPath } from './paths.ts';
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
}

export interface CoworkImportDeps {
  gateway: DataGateway;
  runtime: PluginRuntime;
  dataDir: string;
  /** Installed pack version per rule id, so a finding cites the version that fired. */
  ruleVersions?: Record<string, string> | undefined;
  /** Clock for the grants' `observedAt`. */
  now?: (() => number) | undefined;
}

const HARNESS_INTERFACE = 'cowork';

// An absolute path with no `.git` above it, used when the session names no host
// working directory, so no project is resolved.
const NO_PROJECT_CWD = '/nonexistent/aka-cowork/no-project';

// The longest audit line read back for the session's setup.
const MAX_INIT_LINE_BYTES = 4 * 1024 * 1024;

const EMPTY: CoworkSessionResult = {
  toolCalls: 0,
  llmCalls: 0,
  messagesScanned: 0,
  findings: 0,
  grantsUpdated: false,
  failed: false,
};

/**
 * Imports what one Cowork session appended since its cursor: the session root
 * (with its grants), an `llm_call` per billed reply, a `tool_call` per tool
 * use with its target masked and scanned, commits made by its shell commands,
 * and a capture of every message that carries a finding. Every row is keyed
 * by the session's `local_<id>` and written idempotently. The cursor advances
 * only after every write succeeded. Cowork's own files are only read.
 */
export async function importCoworkSession(
  deps: CoworkImportDeps,
  files: CoworkSessionFiles,
): Promise<CoworkSessionResult> {
  const meta = readCoworkSessionMeta(files.metaPath);
  if (meta === undefined) return { ...EMPTY, failed: true };
  const sessionId = files.localId;
  const cursor = readCoworkCursor(deps.dataDir, sessionId);

  const audit = readAudit(files.auditPath, cursor);
  const transcript =
    files.transcriptPath === undefined
      ? { chunk: '', nextOffset: cursor.transcriptOffset, from: cursor.transcriptOffset }
      : readTail(files.transcriptPath, cursor.transcriptOffset);
  const seedPromptId =
    transcript.from === cursor.transcriptOffset ? cursor.lastPromptId : undefined;

  const usage = parseTranscriptUsage(transcript.chunk);
  const toolCalls = parseTranscriptToolCalls(transcript.chunk);
  const messages = parseTranscript(transcript.chunk, 0, Infinity, files.transcriptPath ?? '');

  let lastPromptId = seedPromptId;
  for (const r of usage) if (r.kind === 'user') lastPromptId = r.promptId;

  const host = (path: string | undefined): string | undefined =>
    path === undefined ? undefined : toHostPath(path, meta);
  const scopeKeyOf = scopeKeyMemo();
  const stamp = (repoKey: string | undefined): string | undefined =>
    stampScopeKey(deps.gateway, repoKey);

  const result: CoworkSessionResult = { ...EMPTY };
  try {
    const assistants = usage.filter((r): r is AssistantUsageRecord => r.kind === 'assistant');
    const provider = await writeRoot(deps.gateway, sessionId, meta, audit.init, assistants, stamp);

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
    const calls = buildToolCalls(sessionId, toolCalls, usage, seedPromptId, ruleVersions, (tc) =>
      stamp(hostCallKey(tc, host, scopeKeyOf)),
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
      const scopeKey = stamp(scopeKeyOf(host(message.cwd)));
      const captured = await deps.runtime.capture(
        {
          kind: message.kind,
          sourceTool: SOURCE_TOOL.ClaudeDesktop,
          text: message.text,
          occurredAt: message.occurredAt,
          metadata: {
            sessionId,
            ...(message.filePath !== '' ? { filePath: message.filePath } : {}),
          },
          ...(scopeKey !== undefined ? { scopeKey } : {}),
        },
        { persist: 'with-findings' },
      );
      result.messagesScanned += 1;
      result.findings += captured.findings.length;
    }

    if (deps.gateway.mergeSessionAttributes !== undefined) {
      const grants = CoworkGrants.parse(buildGrants(meta, audit.init, (deps.now ?? Date.now)()));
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
  if (cwd !== undefined) attributes.cwd = cwd;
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
// record, else the prompt carried from an earlier pass.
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

function llmCallAttributes(
  rec: AssistantUsageRecord,
  provider: string,
  runKey: string | undefined,
  scopeKey: string | undefined,
): LlmCallAttributes {
  const usage = rec.usage;
  const attrs: LlmCallAttributes = {
    model: rec.model,
    provider,
    message_id: rec.messageId,
    uuid: rec.uuid,
  };
  if (rec.parentUuid !== undefined) attrs.parent_uuid = rec.parentUuid;
  if (runKey !== undefined) attrs.run_key = runKey;
  const setNum = (key: string, value: unknown): void => {
    if (typeof value === 'number' && Number.isFinite(value)) attrs[key] = value;
  };
  setNum('input_tokens', usage.input_tokens);
  setNum('output_tokens', usage.output_tokens);
  setNum('cache_creation_input_tokens', usage.cache_creation_input_tokens);
  setNum('cache_read_input_tokens', usage.cache_read_input_tokens);
  const cacheCreation = usage.cache_creation;
  if (isRecord(cacheCreation)) {
    setNum('ephemeral_1h_input_tokens', cacheCreation.ephemeral_1h_input_tokens);
    setNum('ephemeral_5m_input_tokens', cacheCreation.ephemeral_5m_input_tokens);
  }
  const serverToolUse = usage.server_tool_use;
  if (isRecord(serverToolUse)) {
    setNum('web_search_requests', serverToolUse.web_search_requests);
    setNum('web_fetch_requests', serverToolUse.web_fetch_requests);
  }
  if (typeof usage.service_tier === 'string') attrs.service_tier = usage.service_tier;
  if (scopeKey !== undefined) attrs.scope_key = scopeKey;
  return attrs;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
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
      filePaths: tc.filePaths?.map((path) => host(path) ?? path),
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
  return toolCalls.map((tc) => {
    const attributes: ToolCallAttributes = { tool_name: tc.toolName, tool_use_id: tc.toolUseId };
    let inspections: ToolCallInspectionInput[] = [];
    if (tc.target !== undefined) {
      // Mask the whole target first, then cap the masked value, so no secret is
      // split by the cap.
      const { masked, findings } = scanText(tc.target, ruleVersions, {
        locate: true,
        features: {},
      });
      if (masked !== '') attributes.target = truncateTarget(masked);
      inspections = findings.map((f) => ({
        ruleId: f.ruleId,
        ruleName: f.ruleName,
        ruleVersion: f.ruleVersion,
        category: f.category,
        severity: f.severity,
        span: f.span,
        maskedMatch: f.maskedMatch,
        actionTaken: 'log',
        confidence: f.confidence,
        line: f.location.line,
        col: f.location.col,
        context: f.location.context,
        ...(f.variableName === undefined ? {} : { variableName: f.variableName }),
        ...(f.features === undefined ? {} : { features: f.features }),
      }));
    }
    if (tc.isError !== undefined) attributes.is_error = tc.isError;
    if (tc.inputSize !== undefined) attributes.input_size = tc.inputSize;
    if (tc.outputSize !== undefined) attributes.output_size = tc.outputSize;
    if (tc.uuid !== undefined) attributes.uuid = tc.uuid;
    if (tc.parentUuid !== undefined) attributes.parent_uuid = tc.parentUuid;
    const key = runKey(tc.parentUuid);
    if (key !== undefined) attributes.run_key = key;
    const scopeKey = keyOf(tc);
    if (scopeKey !== undefined) attributes.scope_key = scopeKey;
    return {
      sessionId,
      toolUseId: tc.toolUseId,
      parentId: sessionId,
      rootSessionId: sessionId,
      startedAt: tc.occurredAt,
      attributes,
      inspections,
    };
  });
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
      if (!isShellTool(tc.toolName)) continue;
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

// The session's grants: named fields of its session record and audit init.
function buildGrants(
  meta: CoworkSessionMeta,
  init: CoworkAuditInit | undefined,
  now: number,
): CoworkGrants {
  const grants: CoworkGrants = {
    folders: [...meta.folders],
    connectors: meta.connectors.map((c) =>
      c.url === undefined ? { name: c.name } : { name: c.name, url: c.url },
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
