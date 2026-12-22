// Adapted from plugins/claude-code/src/history/scan.test.ts — same
// consent-gated backfill contract, exercised against a synthetic Codex
// rollout file instead of a Claude Code transcript.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { resolveDataGateway } from '@akasecurity/plugin-runtime';
import type { PluginConfig } from '@akasecurity/plugin-sdk';
import { safeMaskedMatch } from '@akasecurity/plugin-sdk';
import type { TriageHit } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { buildTriageHit, scanHistory } from '../../src/history/scan.ts';
import { expectNoEchoOf } from '../helpers/no-echo.ts';

// In standalone mode the effective ruleset is the store's INSTALLED snapshot
// (seeded from bundledDetections() by resolveDataGateway), not ad-hoc packs
// registered into the engine — so the backfill detects with a REAL bundled
// rule (secrets/aws-access-key, critical). Composed at runtime so the repo's
// own secret scanning doesn't flag this file.
const BACKFILL_SECRET = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');

const LEAK_TS = '2026-06-20T12:00:00.000Z';
const NOW = Date.parse('2026-06-24T00:00:00.000Z');

function config(dataDir: string, historicalAccess: 'full' | 'session-only'): PluginConfig {
  return {
    settings: {
      specVersion: 3,
      runMode: 'standalone',
      policy: 'redact',
      historicalAccess,
      dataSharesInPlace: true,
      vaultKeyCustody: 'file',
      vaultInlineReveal: 'masked',
      redactFallback: 'warn',
      bodyRetention: { enabled: false, retainDays: 30 },
      coworkImport: 'on',
    },
    dataDir,
    dbPath: join(dataDir, 'aka.db'),
    settingsDir: dataDir,
    onboarded: true,
    provider: { provider: 'openai' },
  };
}

// Build a rollout root with one session file containing a leaking prompt, a
// benign assistant reply, and a function_call (which the scan must ignore —
// only `message` response_items carry scannable prose).
function seedRollout(root: string, secret: string): void {
  const dayDir = join(root, '2026', '06', '20');
  mkdirSync(dayDir, { recursive: true });
  const lines = [
    JSON.stringify({
      timestamp: LEAK_TS,
      type: 'response_item',
      payload: {
        type: 'message',
        role: 'user',
        content: [{ type: 'input_text', text: `here is a key ${secret}` }],
      },
    }),
    JSON.stringify({
      timestamp: '2026-06-20T12:00:05.000Z',
      type: 'response_item',
      payload: {
        type: 'message',
        role: 'assistant',
        content: [{ type: 'output_text', text: 'nothing sensitive here' }],
      },
    }),
    JSON.stringify({
      timestamp: '2026-06-20T12:00:10.000Z',
      type: 'response_item',
      payload: {
        type: 'function_call',
        name: 'shell',
        arguments: `{"command":"echo ${secret}"}`,
        call_id: 'c1',
      },
    }),
  ];
  writeFileSync(join(dayDir, 'rollout-session.jsonl'), lines.join('\n'));
}

describe('scanHistory', () => {
  let dir: string;
  let rollout: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'aka-scan-data-'));
    rollout = mkdtempSync(join(tmpdir(), 'aka-scan-tx-'));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
    rmSync(rollout, { recursive: true, force: true });
  });

  it('records pre-install findings with the original timestamp and never the raw secret', async () => {
    const SECRET = BACKFILL_SECRET;
    seedRollout(rollout, SECRET);

    const summary = await scanHistory(config(dir, 'full'), {
      dir: rollout,
      windowDays: 30,
      now: NOW,
    });

    expect(summary.consented).toBe(true);
    expect(summary.scanned).toBe(2); // the prompt + the assistant reply; function_call ignored
    expect(summary.findings).toBe(1);
    expect(summary.bySeverity.critical).toBe(1);

    const gateway = resolveDataGateway(config(dir, 'full'));
    try {
      const findings = await gateway.recentFindings({ limit: 25 });
      expect(findings).toHaveLength(1);
      expect(findings[0]?.ruleId).toBe('secrets/aws-access-key');
      expect(findings[0]?.occurredAt).toBe(LEAK_TS);
      expect(JSON.stringify(findings)).not.toContain(SECRET);
    } finally {
      await gateway.close();
    }
  });

  it('is idempotent — re-running records no duplicate findings', async () => {
    seedRollout(rollout, BACKFILL_SECRET);
    const opts = { dir: rollout, windowDays: 30, now: NOW };

    const first = await scanHistory(config(dir, 'full'), opts);
    expect(first.findings).toBe(1);
    expect(first.skipped).toBe(0);

    const second = await scanHistory(config(dir, 'full'), opts);
    expect(second.findings).toBe(0);
    expect(second.skipped).toBeGreaterThanOrEqual(1);

    const gateway = resolveDataGateway(config(dir, 'full'));
    try {
      expect(await gateway.recentFindings({ limit: 25 })).toHaveLength(1);
    } finally {
      await gateway.close();
    }
  });

  it('is a no-op without consent (session-only)', async () => {
    seedRollout(rollout, BACKFILL_SECRET);
    const summary = await scanHistory(config(dir, 'session-only'), {
      dir: rollout,
      windowDays: 30,
      now: NOW,
    });
    expect(summary).toMatchObject({ consented: false, scanned: 0, findings: 0 });

    const gateway = resolveDataGateway(config(dir, 'session-only'));
    try {
      expect(await gateway.recentFindings({ limit: 25 })).toHaveLength(0);
    } finally {
      await gateway.close();
    }
  });
});

describe('buildTriageHit', () => {
  // The fallback is the path a same-value second hit forces: masking leaves this
  // hit's own match legible, the run check sees that value in `others`, and the
  // throw is caught by redactOverlapping. Under it, a neighbour the window cut in
  // half is covered ONLY by the spans the guarded pass already clipped — so a
  // fallback that restarts from `rawContext` and splits on whole values hands the
  // clipped run straight to the judge payload. Revert that line to
  // `let safe = rawContext;` and this case, alone in test/history/, goes red.
  it('keeps a clipped neighbour redacted when the blunt fallback runs', () => {
    const A = 'Qz7Lm2Xv9Kp4Hn8Rt3Wd6Yb1Fc5Gj0S';
    const B = 'Wk4Pq8Zn2Vb6Hm3Xr9Ts5Ld7Gc1Fj0A';
    const finding = (raw: string, start: number) => ({
      ruleId: 'probe/rule',
      category: 'secret' as const,
      severity: 'high' as const,
      rawMatch: raw,
      span: { start, end: start + raw.length },
      confidence: 1,
    });
    const pad = ' '.repeat(103);
    const text = `${B}${pad} ${A} ${A}`;
    const aStart = B.length + pad.length + 1; // the window opens inside B, clipping it
    const fragment = B.slice(aStart - 120);
    const hit = buildTriageHit(text, finding(A, aStart), [
      finding(A, aStart + A.length + 1),
      finding(B, 0),
    ]);
    expectNoEchoOf(hit.context, A); // positive control: the fallback ran
    expect(hit.context).toContain('[REDACTED]');
    expectNoEchoOf(hit.context, fragment); // the claim under test
  });

  it('slices the correct context window and carries safeMaskedMatch(rawMatch) as maskedMatch', () => {
    const text = `padding before the leak ${BACKFILL_SECRET} padding after the leak`;
    const start = text.indexOf(BACKFILL_SECRET);
    const end = start + BACKFILL_SECRET.length;
    const finding = {
      ruleId: 'secrets/aws-access-key',
      category: 'secret' as const,
      severity: 'critical' as const,
      rawMatch: BACKFILL_SECRET,
      span: { start, end },
      confidence: 0.9,
    };

    const hit = buildTriageHit(text, finding);

    expect(hit.context).toBe(
      text.slice(Math.max(0, start - 120), Math.min(text.length, end + 120)),
    );
    expect(hit.maskedMatch).toBe(safeMaskedMatch(BACKFILL_SECRET));
    expect(hit.rawMatch).toBe(BACKFILL_SECRET);
    // No source path was supplied, so filePath is absent — the finding derives
    // '(location unavailable)' downstream rather than an empty-string path.
    expect(hit.filePath).toBeUndefined();
  });

  it('carries the source rollout path when one is supplied, so a surfaced finding can be located and struck', () => {
    const path = '/Users/me/.codex/sessions/2026/06/20/rollout-session.jsonl';
    const text = `padding ${BACKFILL_SECRET} padding`;
    const start = text.indexOf(BACKFILL_SECRET);
    const finding = {
      ruleId: 'secrets/aws-access-key',
      category: 'secret' as const,
      severity: 'critical' as const,
      rawMatch: BACKFILL_SECRET,
      span: { start, end: start + BACKFILL_SECRET.length },
      confidence: 0.9,
    };

    const hit = buildTriageHit(text, finding, [], path);

    expect(hit.filePath).toBe(path);
  });

  it('never sets maskedMatch to the raw value, even for a single-char-local-part email', () => {
    const rawMatch = 'a@test.com';
    const finding = {
      ruleId: 'core-pii/email',
      category: 'pii' as const,
      severity: 'medium' as const,
      rawMatch,
      span: { start: 0, end: rawMatch.length },
      confidence: 0.9,
    };

    const hit = buildTriageHit(rawMatch, finding);

    expect(hit.maskedMatch).not.toBe(rawMatch);
  });

  it("redacts another finding's raw value inside the context window, keeping its own match legible", () => {
    const otherSecret = ['AKIA', 'QZ7WXNTP4LMKD9VJ'].join('');
    const text = `${otherSecret} close by, then ${BACKFILL_SECRET} is the real leak`;
    const otherStart = text.indexOf(otherSecret);
    const start = text.indexOf(BACKFILL_SECRET);
    const finding = {
      ruleId: 'secrets/aws-access-key',
      category: 'secret' as const,
      severity: 'critical' as const,
      rawMatch: BACKFILL_SECRET,
      span: { start, end: start + BACKFILL_SECRET.length },
      confidence: 0.9,
    };
    const other = {
      rawMatch: otherSecret,
      span: { start: otherStart, end: otherStart + otherSecret.length },
    };

    const hit = buildTriageHit(text, finding, [other]);

    expect(hit.context).toContain(BACKFILL_SECRET);
    expect(hit.context).not.toContain(otherSecret);
  });
});

describe('scanHistory — onHit sink', () => {
  let dir: string;
  let rollout: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'aka-scan-onhit-data-'));
    rollout = mkdtempSync(join(tmpdir(), 'aka-scan-onhit-tx-'));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
    rmSync(rollout, { recursive: true, force: true });
  });

  it('is called exactly once per finding, with context sliced from the correct message', async () => {
    const otherSecret = ['AKIA', 'QZ7WXNTP4LMKD9VJ'].join('');
    seedRollout(rollout, BACKFILL_SECRET);

    const otherDayDir = join(rollout, '2026', '06', '21');
    mkdirSync(otherDayDir, { recursive: true });
    writeFileSync(
      join(otherDayDir, 'rollout-other.jsonl'),
      JSON.stringify({
        timestamp: '2026-06-21T12:00:00.000Z',
        type: 'response_item',
        payload: {
          type: 'message',
          role: 'user',
          content: [{ type: 'input_text', text: `here is another key ${otherSecret}` }],
        },
      }),
    );

    const hits: TriageHit[] = [];
    await scanHistory(config(dir, 'full'), { dir: rollout, windowDays: 30, now: NOW }, (hit) => {
      hits.push(hit);
    });

    expect(hits).toHaveLength(2);
    for (const hit of hits) {
      expect(hit.context).toContain(hit.rawMatch);
    }
    const backfillHit = hits.find((h) => h.rawMatch === BACKFILL_SECRET);
    const otherHit = hits.find((h) => h.rawMatch === otherSecret);
    expect(backfillHit?.context).not.toContain(otherSecret);
    expect(otherHit?.context).not.toContain(BACKFILL_SECRET);
    // Each streamed hit carries the real rollout file it was found in, so the
    // remediation redact path can locate and strike the leaked key in place.
    expect(backfillHit?.filePath).toBe(join(rollout, '2026', '06', '20', 'rollout-session.jsonl'));
    expect(otherHit?.filePath).toBe(join(rollout, '2026', '06', '21', 'rollout-other.jsonl'));
  });

  it('redacts a neighboring secret from context when two findings share one message', async () => {
    const otherSecret = ['AKIA', 'QZ7WXNTP4LMKD9VJ'].join('');
    const dayDir = join(rollout, '2026', '06', '20');
    mkdirSync(dayDir, { recursive: true });
    writeFileSync(
      join(dayDir, 'rollout-session.jsonl'),
      JSON.stringify({
        timestamp: LEAK_TS,
        type: 'response_item',
        payload: {
          type: 'message',
          role: 'user',
          content: [
            { type: 'input_text', text: `key one ${BACKFILL_SECRET} and key two ${otherSecret}` },
          ],
        },
      }),
    );

    const hits: TriageHit[] = [];
    await scanHistory(config(dir, 'full'), { dir: rollout, windowDays: 30, now: NOW }, (hit) => {
      hits.push(hit);
    });

    expect(hits).toHaveLength(2);
    const backfillHit = hits.find((h) => h.rawMatch === BACKFILL_SECRET);
    const otherHit = hits.find((h) => h.rawMatch === otherSecret);
    // Each hit's own match stays legible, but its neighbor's raw value never does.
    expect(backfillHit?.context).toContain(BACKFILL_SECRET);
    expect(backfillHit?.context).not.toContain(otherSecret);
    expect(otherHit?.context).toContain(otherSecret);
    expect(otherHit?.context).not.toContain(BACKFILL_SECRET);
  });

  it('keeps scanning the rest of the history when the onHit sink throws', async () => {
    seedRollout(rollout, BACKFILL_SECRET);

    const summary = await scanHistory(
      config(dir, 'full'),
      { dir: rollout, windowDays: 30, now: NOW },
      () => {
        throw new Error('sink exploded');
      },
    );

    // The throw is contained — the sweep still records the finding normally.
    expect(summary.findings).toBe(1);
    expect(summary.scanned).toBe(2);
  });
});

describe('scanHistory — the scope key of each backfilled message', () => {
  // An scp-form remote's userinfo reads as an email address to a scanner, so
  // the fixture builds it from parts.
  const AT = String.fromCharCode(64);
  const gitUser = `git${AT}`;
  let dataDir: string;
  let root: string;
  let workRepo: string;
  let scratch: string;
  beforeEach(() => {
    dataDir = mkdtempSync(join(tmpdir(), 'aka-scan-key-data-'));
    root = mkdtempSync(join(tmpdir(), 'aka-scan-key-tx-'));
    workRepo = mkdtempSync(join(tmpdir(), 'aka-scan-key-repo-'));
    mkdirSync(join(workRepo, '.git'), { recursive: true });
    writeFileSync(
      join(workRepo, '.git', 'config'),
      `[remote "origin"]\n\turl = ${gitUser}github.com:acme/work.git\n`,
    );
    scratch = mkdtempSync(join(tmpdir(), 'aka-scan-key-scratch-'));
  });
  afterEach(() => {
    for (const d of [dataDir, root, workRepo, scratch]) rmSync(d, { recursive: true, force: true });
  });

  const userMessage = (timestamp: string, text: string): string =>
    JSON.stringify({
      timestamp,
      type: 'response_item',
      payload: { type: 'message', role: 'user', content: [{ type: 'input_text', text }] },
    });

  // Rollout A opens in the work checkout, then a turn moves to a scratch
  // directory. Rollout B names no directory at all.
  function seedScoped(): void {
    const dir = join(root, '2026', '06', '20');
    mkdirSync(dir, { recursive: true });
    writeFileSync(
      join(dir, 'rollout-a.jsonl'),
      [
        JSON.stringify({
          timestamp: '2026-06-20T11:59:00.000Z',
          type: 'session_meta',
          payload: { session_id: 'sess-a', cwd: workRepo },
        }),
        userMessage('2026-06-20T12:00:00.000Z', `work note ${BACKFILL_SECRET}`),
        JSON.stringify({
          timestamp: '2026-06-20T12:00:01.000Z',
          type: 'turn_context',
          payload: { turn_id: 'turn-2', cwd: scratch },
        }),
        userMessage('2026-06-20T12:00:02.000Z', `scratch note ${BACKFILL_SECRET}`),
      ].join('\n'),
    );
    writeFileSync(
      join(dir, 'rollout-b.jsonl'),
      userMessage('2026-06-20T12:00:04.000Z', `bare note ${BACKFILL_SECRET}`),
    );
  }

  it('leaves a capture keyless when its rollout names a relative cwd, though the sweep runs inside a keyed checkout', async () => {
    // A relative cwd is walked from this process's own directory, which a
    // rollout does not choose, so it would borrow whatever repository the sweep
    // happens to run in. The control rollout names the same checkout absolutely.
    mkdirSync(join(workRepo, 'src'), { recursive: true });
    const dir = join(root, '2026', '06', '20');
    mkdirSync(dir, { recursive: true });
    const rollout = (name: string, cwd: string, second: string): void => {
      writeFileSync(
        join(dir, `rollout-${name}.jsonl`),
        [
          JSON.stringify({
            timestamp: `2026-06-20T11:59:${second}.000Z`,
            type: 'session_meta',
            payload: { session_id: `sess-${name}`, cwd },
          }),
          userMessage(`2026-06-20T12:00:${second}.000Z`, `note ${name} ${BACKFILL_SECRET}`),
        ].join('\n'),
      );
    };
    rollout('abs', workRepo, '00');
    rollout('dot', '.', '01');
    rollout('sub', 'src', '02');
    const cfg = config(dataDir, 'full');

    const home = process.cwd();
    process.chdir(workRepo);
    try {
      await scanHistory(cfg, { dir: root, now: NOW });
    } finally {
      process.chdir(home);
    }

    const db = new DatabaseSync(cfg.dbPath);
    try {
      const rows = db
        .prepare(
          "SELECT scope_key AS key FROM audit_events WHERE event_type = 'prompt' ORDER BY started_at",
        )
        .all() as { key: string | null }[];
      expect(rows.map((r) => r.key)).toEqual(['github.com/acme/work', null, null]);
    } finally {
      db.close();
    }
  });

  it("keys a capture by its turn's repository, and leaves scratch and cwd-less ones keyless", async () => {
    seedScoped();
    const cfg = config(dataDir, 'full');

    await scanHistory(cfg, { dir: root, now: NOW });

    const db = new DatabaseSync(cfg.dbPath);
    try {
      const rows = db
        .prepare(
          "SELECT scope_key AS key, root_session_id AS root FROM audit_events WHERE event_type = 'prompt' ORDER BY started_at",
        )
        .all() as { key: string | null; root: string | null }[];
      expect(rows.map((r) => r.key)).toEqual(['github.com/acme/work', null, null]);
      // No sessionId was added to the capture: one would re-key the row and its dedup.
      expect(rows.every((r) => r.root === null)).toBe(true);
    } finally {
      db.close();
    }
  });
});
