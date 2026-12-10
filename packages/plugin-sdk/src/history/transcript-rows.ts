// The `llm_call` and `tool_call` rows a transcript reconciler writes, built
// from parsed transcript records. Shared by every reader of the Claude Code
// transcript shape so their rows stay identical.
import type {
  LlmCallAttributes,
  ToolCallAttributes,
  ToolCallInput,
  ToolCallInspectionInput,
} from '@akasecurity/schema';

import { scanText } from '../mask.ts';
import { TARGET_SCAN_MAX_CHARS, truncateTarget } from '../truncate-target.ts';
import type { AssistantUsageRecord, ToolCallRecord } from './claude-transcript.ts';

// Build the `LlmCallAttributes` bag for one assistant usage record.
// Only fields actually present are set — non-Anthropic gateways omit the
// cache/Tier-2 keys, which the all-`.optional()` schema tolerates. `model`/`provider`
// + the four headline token counts are the Tier-1 (generated-column) fields; the
// cache split, server-tool requests, service_tier and the correlation ids ride the bag.
export function llmCallAttributes(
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

  // Tier 1 — headline token counts (also promoted to generated columns).
  setNum(attrs, 'input_tokens', usage.input_tokens);
  setNum(attrs, 'output_tokens', usage.output_tokens);
  setNum(attrs, 'cache_creation_input_tokens', usage.cache_creation_input_tokens);
  setNum(attrs, 'cache_read_input_tokens', usage.cache_read_input_tokens);

  // Tier 2 — 1h vs 5m cache writes are priced differently (usage.cache_creation.*).
  const cacheCreation = usage.cache_creation;
  if (isRecord(cacheCreation)) {
    setNum(attrs, 'ephemeral_1h_input_tokens', cacheCreation.ephemeral_1h_input_tokens);
    setNum(attrs, 'ephemeral_5m_input_tokens', cacheCreation.ephemeral_5m_input_tokens);
  }
  // Server-tool requests are billed per request, separate from tokens.
  const serverToolUse = usage.server_tool_use;
  if (isRecord(serverToolUse)) {
    setNum(attrs, 'web_search_requests', serverToolUse.web_search_requests);
    setNum(attrs, 'web_fetch_requests', serverToolUse.web_fetch_requests);
  }
  // standard/batch/priority → price multiplier.
  if (typeof usage.service_tier === 'string') attrs.service_tier = usage.service_tier;
  // Local-only, and every forward strips it. See scopeKeyMemo for where it comes from.
  if (scopeKey !== undefined) attrs.scope_key = scopeKey;
  return attrs;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

// Set a numeric attribute only when the source is a finite number — keeps absent
// gateway fields out of the bag rather than coercing them to 0 (which would
// mis-report a non-Anthropic provider as having made cache writes it never did).
function setNum(attrs: LlmCallAttributes, key: string, value: unknown): void {
  if (typeof value === 'number' && Number.isFinite(value)) attrs[key] = value;
}

/** What a `tool_call` row carries besides its record: its run and scope keys and the pack versions. */
export interface ToolCallInputOptions {
  runKey: string | undefined;
  scopeKey: string | undefined;
  ruleVersions: Record<string, string> | undefined;
}

// One transcript tool call as a `tool_call` leaf under `sessionId`. The salient
// input is scanned ONCE → the masked target (queryable "which WebFetch / which
// Bash") plus the per-secret findings. scanText is fail-secure: a scan failure
// over-redacts and yields no findings, never leaks. The first
// TARGET_SCAN_MAX_CHARS of the target are masked first and the masked value
// size-capped after, so a secret is redacted whole before truncation and cannot
// straddle the cap. Nothing past the scan limit is scanned or recorded as a finding.
export function toolCallInput(
  sessionId: string,
  tc: ToolCallRecord,
  opts: ToolCallInputOptions,
): ToolCallInput {
  const attributes: ToolCallAttributes = { tool_name: tc.toolName, tool_use_id: tc.toolUseId };
  let inspections: ToolCallInspectionInput[] = [];
  if (tc.target !== undefined) {
    const { masked, findings } = scanText(tc.target, opts.ruleVersions, {
      locate: true,
      features: {},
      scanLimit: TARGET_SCAN_MAX_CHARS,
    });
    if (masked !== '') attributes.target = truncateTarget(masked);
    // actionTaken = 'log': these are observed post-hoc from the transcript, not
    // enforced at the time (the tool already ran) — an audit record, not a block.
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
  if (opts.runKey !== undefined) attributes.run_key = opts.runKey;
  if (opts.scopeKey !== undefined) attributes.scope_key = opts.scopeKey;
  return {
    sessionId,
    toolUseId: tc.toolUseId,
    parentId: sessionId,
    rootSessionId: sessionId,
    startedAt: tc.occurredAt,
    attributes,
    inspections,
  };
}
