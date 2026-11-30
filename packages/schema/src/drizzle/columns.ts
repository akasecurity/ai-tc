// Shared column-name constants for the local store's table definitions.
// One catalog so every table refers to a column by the same name.

export const COL = {
  id: 'id',
  sourceTool: 'source_tool',
  kind: 'kind',
  occurredAt: 'occurred_at',
  contentHash: 'content_hash',
  content: 'content',
  contentExpiredAt: 'content_expired_at',
  metadata: 'metadata',
  eventId: 'event_id',
  ruleId: 'rule_id',
  category: 'category',
  severity: 'severity',
  spanStart: 'span_start',
  spanEnd: 'span_end',
  maskedMatch: 'masked_match',
  actionTaken: 'action_taken',
  confidence: 'confidence',
  scope: 'scope',
  target: 'target',
  action: 'action',
  enabled: 'enabled',
  customKeywords: 'custom_keywords',
  // Recommended-actions columns
  title: 'title',
  status: 'status',
  name: 'name',
  createdAt: 'created_at',
  updatedAt: 'updated_at',
  // Installed-pack columns
  namespace: 'namespace',
  packId: 'pack_id',
  description: 'description',
  version: 'version',
  rulesJson: 'rules_json',
  recordedBy: 'recorded_by',
  open: 'open',
  policyId: 'policy_id',
  lastUsedAt: 'last_used_at',
  revokedAt: 'revoked_at',
  expiresAt: 'expires_at',
  // Detection exceptions columns
  valueFingerprint: 'value_fingerprint',
  valueIdentityFingerprint: 'value_identity_fingerprint',
  keyVersion: 'key_version',
  maskedValue: 'masked_value',
  capability: 'capability',
  maxUses: 'max_uses',
  useCount: 'use_count',
  justification: 'justification',
  conditions: 'conditions',
  createdBy: 'created_by',
  createdVia: 'created_via',
  revokedBy: 'revoked_by',
  revokeReason: 'revoke_reason',
  // Meta data model — Inventory (existence dimension)
  objectType: 'object_type',
  location: 'location',
  hostId: 'host_id',
  attributes: 'attributes',
  firstSeen: 'first_seen',
  lastSeen: 'last_seen',
  osVersion: 'os_version',
  harnessVersion: 'harness_version',
  // Token-usage generated columns on audit_events (json_extract from attributes).
  inputTokens: 'input_tokens',
  outputTokens: 'output_tokens',
  cacheCreationInputTokens: 'cache_creation_input_tokens',
  cacheReadInputTokens: 'cache_read_input_tokens',
  model: 'model',
  provider: 'provider',
  // Added-latency generated column on audit_events (json_extract from
  // attributes) — how long a capture's inspection blocked its caller.
  inspectionMs: 'inspection_ms',
  // Capture-attribute generated columns on audit_events (json_extract from
  // attributes) — the keys the findings reads filter, facet and fold on.
  // `source_tool` reuses `sourceTool` above.
  repo: 'repo',
  filePath: 'file_path',
  toolName: 'tool_name',
  // Usage-member generated columns on audit_events (json_extract from
  // attributes) — the members a cost model prices beyond the token counts.
  serviceTier: 'service_tier',
  ephemeral1hInputTokens: 'ephemeral_1h_input_tokens',
  ephemeral5mInputTokens: 'ephemeral_5m_input_tokens',
  webSearchRequests: 'web_search_requests',
  usageChannel: 'usage_channel',
  // Meta data model — Source / Project
  url: 'url',
  // Meta data model — Inventory API (asset/file/override tables)
  assetType: 'asset_type',
  sub: 'sub',
  flagsJson: 'flags_json',
  metaJson: 'meta_json',
  trust: 'trust',
  toolsJson: 'tools_json',
  projectId: 'project_id',
  path: 'path',
  origin: 'origin',
  defaultAccess: 'default_access',
  findingsCount: 'findings_count',
  blockedAt: 'blocked_at',
  note: 'note',
  access: 'access',
  assetId: 'asset_id',
  provenance: 'provenance',
  // Meta data model — Audit event (timeline fact, self-ref tree)
  parentId: 'parent_id',
  rootSessionId: 'root_session_id',
  eventType: 'event_type',
  harnessId: 'harness_id',
  sourceProjectId: 'source_project_id',
  startedAt: 'started_at',
  endedAt: 'ended_at',
  priority: 'priority',
  // Meta data model — Classified data (class dimension)
  classKey: 'class',
  label: 'label',
  matcher: 'matcher',
  // Meta data model — Inspection definition / finding
  definition: 'definition',
  auditEventId: 'audit_event_id',
  inspectionDefinitionId: 'inspection_definition_id',
  classifiedDataId: 'classified_data_id',
  // Data Shares API — share_destination / share_endpoint / share_call_site /
  // egress_decision_override.
  host: 'host',
  providerId: 'provider_id',
  networkJson: 'network_json',
  destinationId: 'destination_id',
  method: 'method',
  transport: 'transport',
  template: 'template',
  dataClass: 'data_class',
  endpointId: 'endpoint_id',
  project: 'project',
  projectKey: 'project_key',
  file: 'file',
  line: 'line',
  snippet: 'snippet',
  dynamic: 'dynamic',
  vendored: 'vendored',
  decision: 'decision',
  // Finding resolution — findings.finding_key + finding_resolution table.
  // (status/method/createdAt are reused from their existing entries above.)
  findingKey: 'finding_key',
  // Who stands behind a human label — finding_resolution and exceptions.
  confirmedBy: 'confirmed_by',
  // When an attached machine last reported a human label to its deployment.
  labelReportedAt: 'label_reported_at',
  // Preserved first-detection time (epoch millis) — set once on a finding's
  // INSERT and never overwritten on the re-detection upsert, so MTTR / the
  // recently-resolved feed measure from when a finding was FIRST seen rather
  // than the latest re-scan's event (whose occurred_at the upsert overwrites).
  firstDetectedAt: 'first_detected_at',
  // Where a finding sits in the text it was detected in: 1-based column of the
  // match start (the line reuses `line`), and the masked excerpt around it as a
  // FindingContext JSON document.
  col: 'col',
  context: 'context',
  // The name of the variable a detected secret is assigned to. A name only,
  // never the value.
  variableName: 'variable_name',
  resolvedAt: 'resolved_at',
  evidence: 'evidence',
  // Secret vault — the one reversible store. `occurrence_count` on secret_vault
  // counts how often a VALUE was detected (the reuse signal); `pointer_count` on
  // secret_vault_deref counts how many pointers ONE batched render resolved.
  // Different tables, different meanings — deliberately not the same name.
  pointerId: 'pointer_id',
  fingerprintKeyVersion: 'fingerprint_key_version',
  formatVersion: 'format_version',
  ciphertext: 'ciphertext',
  nonce: 'nonce',
  authTag: 'auth_tag',
  occurrenceCount: 'occurrence_count',
  // Set when a PERSON asked for this value to be replaced, rather than a pack
  // enforcing an assignment. Sticky: one row serves every path that vaults the
  // same value, so a later automatic vaulting must not clear it.
  userAuthorized: 'user_authorized',
  at: 'at',
  reason: 'reason',
  outcome: 'outcome',
  grantId: 'grant_id',
  pointerCount: 'pointer_count',
  // Excepted hits: the grant that excepted a hit, and when the hit was seen.
  exceptionId: 'exception_id',
  detectedAt: 'detected_at',
} as const;
