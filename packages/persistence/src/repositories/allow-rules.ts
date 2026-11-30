import { randomUUID } from 'node:crypto';
import type { DatabaseSync, StatementSync } from 'node:sqlite';

import type {
  AllowRule as AllowRuleType,
  AllowRuleBundleEntry,
  AllowRuleInput,
  AllowRuleMatcher,
  ExceptionConditions,
} from '@akasecurity/schema';
import {
  AllowRule,
  allowRuleCoveredRuleIds,
  allowRuleRefusal,
  epochMillisToIso,
} from '@akasecurity/schema';

import { allRows, mapRowsTolerant } from '../internal/rows.ts';
import { escapeLikePattern } from '../internal/sql-text.ts';
import { isUniqueConstraintError } from '../internal/sqlite-errors.ts';

/** Thrown by {@link SqliteAllowRulesRepository.create} for a rule the guardrails refuse. */
export class AllowRuleRefusedError extends Error {
  readonly code = 'allow-rule-refused';
  constructor(message: string) {
    super(message);
    this.name = 'AllowRuleRefusedError';
  }
}

/** Thrown by {@link SqliteAllowRulesRepository.create} when an active rule already matches the same thing in the same place. */
export class DuplicateAllowRuleError extends Error {
  readonly code = 'duplicate-allow-rule';
  constructor(readonly existingId: string) {
    super(`An active allow rule already covers this (${existingId.slice(0, 8)}).`);
    this.name = 'DuplicateAllowRuleError';
  }
}

/** Thrown by {@link SqliteAllowRulesRepository.getByIdPrefix} when the prefix matches more than one rule. */
export class AmbiguousAllowRuleIdError extends Error {
  readonly code = 'ambiguous-allow-rule-id';
  constructor(prefix: string) {
    super(`"${prefix}" matches more than one allow rule — add more characters`);
    this.name = 'AmbiguousAllowRuleIdError';
  }
}

interface AllowRuleRow {
  id: string;
  kind: string;
  matcher: string;
  label: string;
  justification: string;
  conditions: string | null;
  use_count: number;
  last_used_at: number | null;
  created_by: string;
  created_via: string;
  created_at: number;
  updated_at: number;
  revoked_at: number | null;
  revoked_by: string | null;
  revoke_reason: string | null;
}

// Keys in a fixed order, so the same rule always serializes to the same text
// and the duplicate check can compare it.
function matcherJson(matcher: AllowRuleMatcher): string {
  switch (matcher.kind) {
    case 'identity':
      return JSON.stringify({
        kind: matcher.kind,
        attribute: matcher.attribute,
        fingerprints: [...matcher.fingerprints]
          .sort((a, b) => a.ruleId.localeCompare(b.ruleId))
          .map((fp) => ({ ruleId: fp.ruleId, valueFingerprint: fp.valueFingerprint })),
        keyVersion: matcher.keyVersion,
      });
    case 'email-domain':
      return JSON.stringify({ kind: matcher.kind, domain: matcher.domain });
    case 'path':
      return JSON.stringify({
        kind: matcher.kind,
        glob: matcher.glob,
        category: matcher.category,
        ...(matcher.ruleId === undefined ? {} : { ruleId: matcher.ruleId }),
      });
  }
}

function conditionsJson(conditions: ExceptionConditions | null): string | null {
  if (conditions === null) return null;
  const entries = Object.entries(conditions).filter(([, v]) => v !== undefined);
  if (entries.length === 0) return null;
  return JSON.stringify(Object.fromEntries(entries.sort(([a], [b]) => a.localeCompare(b))));
}

/** The local store's allow rules. */
export class SqliteAllowRulesRepository {
  private readonly insertStmt: StatementSync;
  private readonly findActiveStmt: StatementSync;
  private readonly listActiveStmt: StatementSync;
  private readonly listAllStmt: StatementSync;
  private readonly revokeStmt: StatementSync;
  private readonly useStmt: StatementSync;

  constructor(
    private readonly db: DatabaseSync,
    private readonly now: () => number = () => Date.now(),
    // Told after a rule is created or revoked, so what is derived from the set
    // of active rules (the Claude Code mod's policy snapshot) is rewritten with it.
    private readonly onChange: () => void = () => undefined,
  ) {
    this.insertStmt = db.prepare(
      `INSERT INTO allow_rules
         (id, kind, matcher, label, justification, conditions, use_count, last_used_at,
          created_by, created_via, created_at, updated_at, revoked_at, revoked_by, revoke_reason)
       VALUES
         (:id, :kind, :matcher, :label, :justification, :conditions, 0, NULL,
          :createdBy, :createdVia, :now, :now, NULL, NULL, NULL)`,
    );
    this.findActiveStmt = db.prepare(
      `SELECT id FROM allow_rules
        WHERE revoked_at IS NULL AND matcher = :matcher AND conditions IS :conditions
        LIMIT 1`,
    );
    this.listActiveStmt = db.prepare(
      'SELECT * FROM allow_rules WHERE revoked_at IS NULL ORDER BY created_at DESC, id DESC',
    );
    this.listAllStmt = db.prepare('SELECT * FROM allow_rules ORDER BY created_at DESC, id DESC');
    this.revokeStmt = db.prepare(
      `UPDATE allow_rules
          SET revoked_at = :now, revoked_by = :revokedBy, revoke_reason = :reason, updated_at = :now
        WHERE id = :id AND revoked_at IS NULL`,
    );
    this.useStmt = db.prepare(
      `UPDATE allow_rules
          SET use_count = use_count + 1, last_used_at = :now, updated_at = :now
        WHERE id = :id AND revoked_at IS NULL`,
    );
  }

  /** Write a rule the guardrails accept, refusing one an active rule already covers. */
  create(input: AllowRuleInput): Promise<AllowRuleType> {
    const refusal = allowRuleRefusal(input.matcher, input.conditions);
    if (refusal !== null) return Promise.reject(new AllowRuleRefusedError(refusal));
    const matcher = matcherJson(input.matcher);
    const conditions = conditionsJson(input.conditions);
    const existing = this.findActiveStmt.get({ matcher, conditions }) as { id: string } | undefined;
    if (existing) return Promise.reject(new DuplicateAllowRuleError(existing.id));
    const id = randomUUID();
    const now = this.now();
    try {
      this.insertStmt.run({
        id,
        kind: input.matcher.kind,
        matcher,
        label: input.label,
        justification: input.justification,
        conditions,
        createdBy: input.createdBy,
        createdVia: input.createdVia,
        now,
      });
    } catch (err) {
      // Another process wrote the same rule after the check above.
      if (!isUniqueConstraintError(err)) {
        return Promise.reject(err instanceof Error ? err : new Error('allow rule write failed'));
      }
      const winner = this.findActiveStmt.get({ matcher, conditions }) as { id: string } | undefined;
      return Promise.reject(new DuplicateAllowRuleError(winner?.id ?? id));
    }
    this.onChange();
    const row = this.db
      .prepare('SELECT * FROM allow_rules WHERE id = ?')
      .get(id) as unknown as AllowRuleRow;
    return Promise.resolve(parseAllowRuleRow(row));
  }

  /** Newest first. Revoked rules only with `includeRevoked`. A malformed row is skipped. */
  list(opts: { includeRevoked?: boolean } = {}): Promise<AllowRuleType[]> {
    const rows = allRows<AllowRuleRow>(
      opts.includeRevoked ? this.listAllStmt : this.listActiveStmt,
      {},
    );
    return Promise.resolve(mapRowsTolerant(rows, parseAllowRuleRow));
  }

  /** Exact id or unique prefix, revoked or not. */
  getByIdPrefix(prefix: string): Promise<AllowRuleType | undefined> {
    if (prefix.length === 0) return Promise.resolve(undefined);
    const rows = allRows<AllowRuleRow>(
      this.db.prepare(
        String.raw`SELECT * FROM allow_rules WHERE id LIKE :pattern ESCAPE '\' LIMIT 2`,
      ),
      { pattern: `${escapeLikePattern(prefix)}%` },
    );
    if (rows.length > 1) return Promise.reject(new AmbiguousAllowRuleIdError(prefix));
    const match = rows[0];
    if (!match) return Promise.resolve(undefined);
    try {
      return Promise.resolve(parseAllowRuleRow(match));
    } catch {
      return Promise.resolve(undefined);
    }
  }

  /** Revoke an active rule. True when a row changed. */
  revoke(id: string, revokedBy: string, reason?: string): Promise<boolean> {
    const result = this.revokeStmt.run({ id, revokedBy, reason: reason ?? null, now: this.now() });
    const changed = Number(result.changes) === 1;
    if (changed) this.onChange();
    return Promise.resolve(changed);
  }

  /**
   * The active rules the runtime evaluates. An identity rule written under
   * another fingerprint key version can never match, so it is left out.
   */
  activeBundleEntries(keyVersion: number | null): Promise<AllowRuleBundleEntry[]> {
    const rules = mapRowsTolerant(
      allRows<AllowRuleRow>(this.listActiveStmt, {}),
      parseAllowRuleRow,
    );
    return Promise.resolve(
      rules
        .filter(
          (rule) => rule.matcher.kind !== 'identity' || rule.matcher.keyVersion === keyVersion,
        )
        .map((rule) => ({ id: rule.id, matcher: rule.matcher, conditions: rule.conditions })),
    );
  }

  /** The detection rules the active rules can let a hit of through; see allowRuleCoveredRuleIds. */
  coveredRuleIds(rules?: readonly { id: string; category: string }[]): string[] {
    const active = mapRowsTolerant(
      allRows<AllowRuleRow>(this.listActiveStmt, {}),
      parseAllowRuleRow,
    );
    return active.flatMap((rule) => allowRuleCoveredRuleIds(rule.matcher, rules));
  }

  /** Count one capture's use of each rule. */
  recordUse(ids: readonly string[]): Promise<void> {
    const now = this.now();
    for (const id of new Set(ids)) this.useStmt.run({ id, now });
    return Promise.resolve();
  }
}

function parseAllowRuleRow(row: AllowRuleRow): AllowRuleType {
  const rule = AllowRule.parse({
    id: row.id,
    matcher: JSON.parse(row.matcher) as unknown,
    label: row.label,
    justification: row.justification,
    conditions: row.conditions === null ? null : (JSON.parse(row.conditions) as unknown),
    useCount: row.use_count,
    lastUsedAt: row.last_used_at === null ? null : epochMillisToIso(row.last_used_at),
    createdBy: row.created_by,
    createdVia: row.created_via,
    createdAt: epochMillisToIso(row.created_at),
    updatedAt: epochMillisToIso(row.updated_at),
    revokedAt: row.revoked_at === null ? null : epochMillisToIso(row.revoked_at),
    revokedBy: row.revoked_by,
    revokeReason: row.revoke_reason,
  });
  if (rule.matcher.kind !== row.kind) throw new Error(`allow rule ${row.id} has a mismatched kind`);
  return rule;
}
