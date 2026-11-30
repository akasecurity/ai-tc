import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type {
  CaptureInput,
  PluginConfig,
  RepoAttribution,
  ScanLedgerEntry,
} from '@akasecurity/plugin-sdk';
import { contentHashOf, resolveRepoAttribution } from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { scanAllRepos, scanWorktree } from '../src/scan.ts';

const {
  capture,
  close,
  knownContentHashes,
  rulesetFingerprint,
  scanIsolationDegraded,
  scanLedger,
  scanLedgerPaths,
  recordScanned,
  openAtRestKeysForPath,
  resolvedAtRestKeysForPath,
  insertResolution,
  recordProjectEgress,
} = vi.hoisted(() => ({
  capture: vi.fn(),
  close: vi.fn(),
  knownContentHashes: vi.fn(),
  rulesetFingerprint: vi.fn(),
  scanIsolationDegraded: vi.fn(() => false),
  scanLedger: vi.fn(),
  scanLedgerPaths: vi.fn(),
  recordScanned: vi.fn(),
  openAtRestKeysForPath: vi.fn(),
  resolvedAtRestKeysForPath: vi.fn(),
  insertResolution: vi.fn(),
  recordProjectEgress: vi.fn(),
}));

vi.mock('@akasecurity/plugin-runtime', () => ({
  resolveDataGateway: vi.fn(() => ({
    knownContentHashes,
    scanLedger,
    scanLedgerPaths,
    recordScanned,
    openAtRestKeysForPath,
    resolvedAtRestKeysForPath,
    insertResolution,
    recordProjectEgress,
  })),
}));

vi.mock('@akasecurity/plugin-sdk', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  // Called through, so every case resolves the real fixture repositories. A
  // spy, so the scope-key cases can count how often the scan reads one.
  const real = actual.resolveRepoAttribution as (cwd: string) => RepoAttribution;
  return {
    ...actual,
    createPluginRuntime: vi.fn(() => ({
      capture,
      close,
      rulesetFingerprint,
      scanIsolationDegraded,
    })),
    resolveRepoAttribution: vi.fn(real),
  };
});

// dataSharesInPlace mirrors the schema default, so this suite exercises the
// same egress-enabled path a real scan takes. The egress writes themselves are
// asserted in ./egress.test.ts.
const config = { settings: { dataSharesInPlace: true } } as PluginConfig;

function capturedInputs(): CaptureInput[] {
  return capture.mock.calls.map(([input]) => input as CaptureInput);
}

function recordedEntries(): ScanLedgerEntry[] {
  return recordScanned.mock.calls.flatMap(([entries]) => entries as ScanLedgerEntry[]);
}

// Mirrors persistence's ResolutionInput shape structurally — the scanner
// package doesn't depend on @akasecurity/persistence directly, so this
// stays a plain local type rather than importing one just for test typing.
interface ResolutionCall {
  findingKey: string;
  status: string;
  method: string;
  resolvedAt: number;
  evidence: string;
}

function insertedResolutions(): ResolutionCall[] {
  return insertResolution.mock.calls.map(([input]) => input as ResolutionCall);
}

let tmp: string;

beforeEach(() => {
  vi.clearAllMocks();
  capture.mockResolvedValue({ action: 'allow', text: null, findings: [] });
  close.mockResolvedValue(undefined);
  // Fresh set per call: the scanner mutates it, and clean files never become
  // events, so the real gateway would not remember them across runs.
  knownContentHashes.mockImplementation(() => Promise.resolve(new Set<string>()));
  rulesetFingerprint.mockResolvedValue('ruleset-v1');
  // The healthy default: isolation intact, so the ledger advances as usual.
  scanIsolationDegraded.mockReturnValue(false);
  scanLedger.mockResolvedValue(new Map());
  scanLedgerPaths.mockResolvedValue([]);
  recordScanned.mockResolvedValue(undefined);
  recordProjectEgress.mockResolvedValue({
    destinations: 0,
    endpoints: 0,
    callSites: 0,
    truncated: false,
    droppedFiles: [],
  });
  // No prior open at-rest findings by default — most tests don't care about
  // the resolver, so this keeps computeResolutions() a no-op (empty diff)
  // unless a test explicitly seeds a prior key.
  openAtRestKeysForPath.mockResolvedValue([]);
  // No redetect candidates by default — most tests don't care about the
  // redetect side, so this keeps reopenRedetectedFindings a no-op unless a
  // test explicitly seeds a resolved key.
  resolvedAtRestKeysForPath.mockResolvedValue([]);
  insertResolution.mockResolvedValue(undefined);
  tmp = mkdtempSync(join(tmpdir(), 'aka-scan-test-'));
});

afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

function write(rel: string, content: string): void {
  const full = join(tmp, rel);
  mkdirSync(full.slice(0, full.lastIndexOf('/')), { recursive: true });
  writeFileSync(full, content);
}

describe('scanWorktree — provenance', () => {
  it('stamps every captured file with the caller-supplied sourceTool', async () => {
    write('src/a.ts', 'const a = 1;');
    write('src/b.ts', 'const b = 2;');

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'cursor' });

    const inputs = capturedInputs();
    expect(inputs).toHaveLength(2);
    for (const input of inputs) {
      expect(input.sourceTool).toBe('cursor');
      expect(input.kind).toBe('code_change');
    }
  });

  it('threads a different sourceTool untouched', async () => {
    write('src/a.ts', 'const a = 1;');

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'github-copilot' });

    expect(capturedInputs().map((i) => i.sourceTool)).toEqual(['github-copilot']);
  });
});

describe('scanWorktree — scan ledger', () => {
  // The ledger key is a hash DERIVED from the ruleset fingerprint combined with
  // the egress extraction material, not the bare fingerprint — so an extractor
  // or registry change invalidates the ledger exactly like a new rule pack does.
  it('keys the ledger on a derived hash that moves with the ruleset fingerprint', async () => {
    write('src/a.ts', 'const a = 1;');

    rulesetFingerprint.mockResolvedValue('ruleset-v42');
    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });
    const keyV42 = scanLedger.mock.calls.at(-1)?.[0] as string;

    rulesetFingerprint.mockResolvedValue('ruleset-v43');
    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });
    const keyV43 = scanLedger.mock.calls.at(-1)?.[0] as string;

    expect(keyV42).toMatch(/^[0-9a-f]{64}$/);
    expect(keyV42).not.toBe('ruleset-v42');
    expect(keyV43).not.toBe(keyV42);
  });

  it('writes no ledger rows at all when the scan lost its isolated worker', async () => {
    // The ledger key was derived BEFORE the walk, from the full ruleset. If a
    // scan lost its worker partway through, everything after that point ran
    // without the pulled/custom rules — so writing these rows would file a
    // partial scan under the full ruleset's hash, and the next run would skip
    // exactly the files the dropped rules never saw. Skipping the batch costs a
    // re-read; writing it hides the gap forever.
    write('src/a.ts', 'const a = 1;');
    write('src/b.ts', 'const b = 2;');
    scanIsolationDegraded.mockReturnValue(true);

    const summary = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(recordScanned).not.toHaveBeenCalled();
    // The files were still scanned and still reported — only the "you can skip
    // these next time" claim is withheld.
    expect(summary.scanned).toBe(2);
  });

  it('records a ledger entry for every processed file — including clean ones', async () => {
    write('src/a.ts', 'const a = 1;');
    write('src/b.ts', 'const b = 2;');

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    const entries = recordedEntries();
    expect(entries.map((e) => e.path).sort()).toEqual([
      join(tmp, 'src/a.ts'),
      join(tmp, 'src/b.ts'),
    ]);
    // Entries must be written under exactly the key the ledger was READ with —
    // if the two ever diverged, every scan would miss and re-read the whole tree.
    const readKey = scanLedger.mock.calls.at(-1)?.[0] as string;
    for (const entry of entries) {
      expect(entry.rulesetHash).toBe(readKey);
      expect(entry.contentHash).toMatch(/^[0-9a-f]{64}$/);
      expect(entry.mtime).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    }
  });

  it('skips unchanged files (same mtime) without re-running detection', async () => {
    write('src/a.ts', 'const a = 1;');

    // First run populates the ledger; feed its entries back as the prior state.
    const first = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });
    expect(first.scanned).toBe(1);
    const prior = new Map(
      recordedEntries().map((e) => [e.path, { mtime: e.mtime, contentHash: e.contentHash }]),
    );
    scanLedger.mockResolvedValue(prior);
    capture.mockClear();

    const second = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(capture).not.toHaveBeenCalled();
    expect(second.scanned).toBe(0);
    expect(second.skipped).toBe(1);
  });

  it('skips detection on an mtime-only touch (same content hash) and refreshes the ledger', async () => {
    write('src/a.ts', 'const a = 1;');
    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });
    const entry = recordedEntries()[0];
    expect(entry).toBeDefined();
    if (!entry) return;
    scanLedger.mockResolvedValue(
      new Map([[entry.path, { mtime: entry.mtime, contentHash: entry.contentHash }]]),
    );
    capture.mockClear();
    recordScanned.mockClear();

    // Bump mtime without changing content.
    const touched = new Date(Date.now() + 60_000);
    utimesSync(entry.path, touched, touched);

    const summary = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(capture).not.toHaveBeenCalled();
    expect(summary.skipped).toBe(1);
    // The refreshed entry carries the NEW mtime so the next run skips at tier 1.
    const refreshed = recordedEntries().find((e) => e.path === entry.path);
    expect(refreshed?.mtime).not.toBe(entry.mtime);
    expect(refreshed?.contentHash).toBe(entry.contentHash);
  });

  it('rescans a file whose content changed', async () => {
    write('src/a.ts', 'const a = 1;');
    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });
    const entry = recordedEntries()[0];
    expect(entry).toBeDefined();
    if (!entry) return;
    scanLedger.mockResolvedValue(
      new Map([[entry.path, { mtime: entry.mtime, contentHash: entry.contentHash }]]),
    );
    capture.mockClear();

    write('src/a.ts', 'const a = 2; // changed');
    const touched = new Date(Date.now() + 60_000);
    utimesSync(entry.path, touched, touched);

    const summary = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(capture).toHaveBeenCalledTimes(1);
    expect(summary.scanned).toBe(1);
  });

  it('rescans everything when the ruleset fingerprint changes (gateway returns no entries)', async () => {
    write('src/a.ts', 'const a = 1;');
    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });
    const firstKey = scanLedger.mock.calls.at(-1)?.[0] as string;
    capture.mockClear();

    // A new rule pack: the fingerprint moves, and the gateway (which filters by
    // ruleset hash) returns an empty ledger — everything is a miss again.
    rulesetFingerprint.mockResolvedValue('ruleset-v2');
    scanLedger.mockResolvedValue(new Map());

    const summary = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    const secondKey = scanLedger.mock.calls.at(-1)?.[0] as string;
    expect(secondKey).not.toBe(firstKey);
    expect(capture).toHaveBeenCalledTimes(1);
    expect(summary.scanned).toBe(1);
    expect(recordedEntries().at(-1)?.rulesetHash).toBe(secondKey);
  });

  it('ledgers files skipped by the cross-repo content-hash dedup', async () => {
    write('src/a.ts', 'const same = 1;');
    write('src/b.ts', 'const same = 1;');

    const summary = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(summary.scanned).toBe(1);
    expect(summary.skipped).toBe(1);
    // Both paths land in the ledger so the next run skips both by mtime.
    expect(recordedEntries()).toHaveLength(2);
  });
});

describe('scanWorktree — re-scan resolver', () => {
  it('auto-resolves a prior at-rest finding when a re-scan of its file finds nothing there', async () => {
    write('src/a.ts', 'const a = 1; // secret removed');
    openAtRestKeysForPath.mockResolvedValue(['key-a']);
    capture.mockResolvedValue({ action: 'log', text: 'const a = 1;', findings: [] });

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(openAtRestKeysForPath).toHaveBeenCalledWith(join(tmp, 'src/a.ts'));
    expect(insertedResolutions()).toHaveLength(1);
    const call = insertedResolutions()[0];
    expect(call).toMatchObject({
      findingKey: 'key-a',
      status: 'resolved',
      method: 'fixed-at-source',
    });
    expect(typeof call?.resolvedAt).toBe('number');
    const evidence = JSON.parse(call?.evidence ?? '{}') as { contentHash?: string };
    expect(evidence.contentHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('leaves an unrelated prior key open when the finding it belongs to still reproduces', async () => {
    write('src/a.ts', 'const secret = "still-here";');
    openAtRestKeysForPath.mockResolvedValue(['key-a']);
    capture.mockResolvedValue({
      action: 'log',
      text: 'const secret = "still-here";',
      findings: [{ ruleId: 'secrets/x', severity: 'high', category: 'secret' }],
      findingKeys: ['key-a'],
    });

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(insertResolution).not.toHaveBeenCalled();
  });

  it('closes a prior at-rest finding an exception now covers as excepted, and does not count it', async () => {
    write('src/a.ts', 'const owner = "EX_OWN_VALUE";');
    openAtRestKeysForPath.mockResolvedValue(['key-a']);
    const excepted = { ruleId: 'core-pii/email', severity: 'medium', category: 'pii' };
    capture.mockResolvedValue({
      action: 'log',
      text: 'const owner = "EX_OWN_VALUE";',
      findings: [excepted],
      exceptedFindings: [excepted],
      findingKeys: [],
      exceptedFindingKeys: ['key-a'],
    });

    const summary = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(insertedResolutions()).toEqual([
      expect.objectContaining({ findingKey: 'key-a', status: 'resolved', method: 'exception' }),
    ]);
    expect(summary.findings).toBe(0);
    expect(summary.byRule).toEqual({});
  });

  it('resolves a prior at-rest finding when its file has been deleted, with deleted evidence', async () => {
    const gonePath = join(tmp, 'src/gone.ts');
    scanLedger.mockResolvedValue(
      new Map([[gonePath, { mtime: '2020-01-01T00:00:00.000Z', contentHash: 'deadbeef' }]]),
    );
    scanLedgerPaths.mockResolvedValue([gonePath]);
    openAtRestKeysForPath.mockImplementation((path: string) =>
      Promise.resolve(path === gonePath ? ['key-b'] : []),
    );

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(openAtRestKeysForPath).toHaveBeenCalledWith(gonePath);
    expect(insertedResolutions()).toHaveLength(1);
    const call = insertedResolutions()[0];
    expect(call).toMatchObject({
      findingKey: 'key-b',
      status: 'resolved',
      method: 'fixed-at-source',
    });
    const evidence = JSON.parse(call?.evidence ?? '{}') as { deleted?: boolean };
    expect(evidence).toEqual({ deleted: true });
  });

  it("resolves a deleted file's prior finding even when its ledger row predates the current ruleset", async () => {
    const gonePath = join(tmp, 'src/gone.ts');
    // The current ruleset has no row for the file; only the path read does.
    scanLedger.mockResolvedValue(new Map());
    scanLedgerPaths.mockResolvedValue([gonePath]);
    openAtRestKeysForPath.mockImplementation((path: string) =>
      Promise.resolve(path === gonePath ? ['key-old'] : []),
    );

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(insertedResolutions()).toEqual([
      expect.objectContaining({ findingKey: 'key-old', status: 'resolved' }),
    ]);
  });

  it('rotation: resolves the old key and never resolves the newly opened key', async () => {
    write('src/a.ts', 'const secret = "rotated-value";');
    openAtRestKeysForPath.mockResolvedValue(['key-old']);
    capture.mockResolvedValue({
      action: 'log',
      text: 'const secret = "rotated-value";',
      findings: [{ ruleId: 'secrets/x', severity: 'high', category: 'secret' }],
      findingKeys: ['key-new'],
    });

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(insertResolution).toHaveBeenCalledTimes(1);
    expect(insertResolution).toHaveBeenCalledWith(
      expect.objectContaining({ findingKey: 'key-old', method: 'fixed-at-source' }),
    );
    expect(insertResolution).not.toHaveBeenCalledWith(
      expect.objectContaining({ findingKey: 'key-new' }),
    );
  });

  it('re-opens a redetected finding whose key was previously resolved (secret removed, then re-added identically)', async () => {
    write('src/a.ts', 'const secret = "aws-key-value";');
    // Not in the open backlog: its latest disposition was 'resolved' (a prior
    // scan saw the secret gone and marked it fixed-at-source) — but this scan
    // detects it again at the same path with the same finding_key.
    openAtRestKeysForPath.mockResolvedValue([]);
    resolvedAtRestKeysForPath.mockResolvedValue(['key-a']);
    capture.mockResolvedValue({
      action: 'log',
      text: 'const secret = "aws-key-value";',
      findings: [{ ruleId: 'secrets/x', severity: 'high', category: 'secret' }],
      findingKeys: ['key-a'],
    });

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(resolvedAtRestKeysForPath).toHaveBeenCalledWith(join(tmp, 'src/a.ts'));
    expect(insertedResolutions()).toHaveLength(1);
    const call = insertedResolutions()[0];
    expect(call).toMatchObject({
      findingKey: 'key-a',
      status: 'open',
      method: 'redetected',
    });
    expect(typeof call?.resolvedAt).toBe('number');
    const evidence = JSON.parse(call?.evidence ?? '{}') as {
      reason?: string;
      contentHash?: string;
    };
    expect(evidence.reason).toBe('redetected');
    expect(evidence.contentHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('sweeps a key that is open-at-rest because it was DISMISSED, like any other', async () => {
    // The sweep is disposition-blind: it resolves whatever
    // openAtRestKeysForPath returns, and that read classifies on
    // `IS NOT 'resolved'` — so a dismissal, which is a judgement rather than a
    // fix, leaves its key in the backlog. (That the repository really returns a
    // dismissed key is pinned in
    // packages/persistence/test/repositories/resolutions.test.ts; what is
    // driven here is the real resolveRemovedFindings acting on one.)
    //
    // This is what makes the dashboard's dismissal reversible by removal: the
    // value leaves the file, this sweep writes `resolved`/`fixed-at-source`
    // over the dismissal, and a later scan that finds the value again
    // redetects it. The Dismiss dialog's copy states that outcome, so a change
    // here that taught the sweep to skip dismissed keys must go red rather than
    // silently make that copy wrong in the other direction.
    write('src/a.ts', 'const a = 1; // the dismissed secret was removed');
    openAtRestKeysForPath.mockResolvedValue(['key-dismissed']);
    capture.mockResolvedValue({ action: 'log', text: 'const a = 1;', findings: [] });

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(insertedResolutions()).toHaveLength(1);
    expect(insertedResolutions()[0]).toMatchObject({
      findingKey: 'key-dismissed',
      status: 'resolved',
      method: 'fixed-at-source',
    });
  });

  it('does not re-open a brand-new finding_key with no resolution history', async () => {
    write('src/a.ts', 'const secret = "never-seen-before";');
    capture.mockResolvedValue({
      action: 'log',
      text: 'const secret = "never-seen-before";',
      findings: [{ ruleId: 'secrets/x', severity: 'high', category: 'secret' }],
      findingKeys: ['key-fresh'],
    });
    // Default mocks: openAtRestKeysForPath => [], resolvedAtRestKeysForPath => []
    // (never resolved, so nothing to re-open — it's already implicitly open).

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(insertResolution).not.toHaveBeenCalled();
  });

  it('does no resolver work for a file skipped as unchanged (tier-1 mtime match)', async () => {
    write('src/a.ts', 'const a = 1;');
    const first = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });
    expect(first.scanned).toBe(1);
    const prior = new Map(
      recordedEntries().map((e) => [e.path, { mtime: e.mtime, contentHash: e.contentHash }]),
    );
    scanLedger.mockResolvedValue(prior);
    openAtRestKeysForPath.mockClear();
    resolvedAtRestKeysForPath.mockClear();
    insertResolution.mockClear();

    const second = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(second.skipped).toBe(1);
    expect(openAtRestKeysForPath).not.toHaveBeenCalled();
    expect(resolvedAtRestKeysForPath).not.toHaveBeenCalled();
    expect(insertResolution).not.toHaveBeenCalled();
  });

  it('content-hash dedup (tier 3) does not starve the resolver: a changed file whose new content matches a known hash is still scanned while it has open keys', async () => {
    // a.ts's secret was deleted, leaving content byte-identical to an already
    // recorded clean file — its hash is in knownContentHashes, so without the
    // open-key check the tier-3 dedup would skip capture() AND the resolver,
    // stranding key-a open forever.
    const cleaned = 'const a = 1;';
    write('src/a.ts', cleaned);
    knownContentHashes.mockImplementation(() => Promise.resolve(new Set([contentHashOf(cleaned)])));
    openAtRestKeysForPath.mockResolvedValue(['key-a']);
    capture.mockResolvedValue({ action: 'log', text: cleaned, findings: [] });

    const summary = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(summary.scanned).toBe(1);
    expect(capture).toHaveBeenCalledTimes(1);
    expect(insertedResolutions()).toHaveLength(1);
    expect(insertedResolutions()[0]).toMatchObject({
      findingKey: 'key-a',
      status: 'resolved',
      method: 'fixed-at-source',
    });
  });

  it('content-hash dedup (tier 3) still skips a known-content file with no open keys', async () => {
    const clean = 'const a = 1;';
    write('src/a.ts', clean);
    knownContentHashes.mockImplementation(() => Promise.resolve(new Set([contentHashOf(clean)])));
    // Default openAtRestKeysForPath => [] — nothing open on this path.

    const summary = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(summary.skipped).toBe(1);
    expect(capture).not.toHaveBeenCalled();
    expect(insertResolution).not.toHaveBeenCalled();
  });
});

describe('scanAllRepos', () => {
  it('stamps discovered-repo captures with the caller-supplied sourceTool', async () => {
    write('repo/src/a.ts', 'const a = 1;');
    mkdirSync(join(tmp, 'repo/.git'), { recursive: true });

    const summary = await scanAllRepos(config, {
      searchRoots: [tmp],
      sourceTool: 'cursor',
    });

    expect(summary.repos.map((r) => r.rootDir)).toEqual([join(tmp, 'repo')]);
    const inputs = capturedInputs();
    expect(inputs).toHaveLength(1);
    expect(inputs[0]?.sourceTool).toBe('cursor');
  });

  it('records ledger updates per repo (partial progress on a long sweep)', async () => {
    write('repo-a/src/a.ts', 'const a = 1;');
    write('repo-b/src/b.ts', 'const b = 2;');
    mkdirSync(join(tmp, 'repo-a/.git'), { recursive: true });
    mkdirSync(join(tmp, 'repo-b/.git'), { recursive: true });

    await scanAllRepos(config, { searchRoots: [tmp], sourceTool: 'claude-code' });

    // One recordScanned call per repo, not one for the whole sweep.
    expect(recordScanned).toHaveBeenCalledTimes(2);
    expect(recordedEntries()).toHaveLength(2);
  });

  it('skips unchanged repos entirely on a re-run', async () => {
    write('repo/src/a.ts', 'const a = 1;');
    mkdirSync(join(tmp, 'repo/.git'), { recursive: true });
    await scanAllRepos(config, { searchRoots: [tmp], sourceTool: 'claude-code' });
    scanLedger.mockResolvedValue(
      new Map(
        recordedEntries().map((e) => [e.path, { mtime: e.mtime, contentHash: e.contentHash }]),
      ),
    );
    capture.mockClear();

    const summary = await scanAllRepos(config, { searchRoots: [tmp], sourceTool: 'claude-code' });

    expect(capture).not.toHaveBeenCalled();
    expect(summary.totalScanned).toBe(0);
    expect(summary.totalSkipped).toBe(1);
  });
});

describe('record dedupe marker', () => {
  it("captures with dedupe: 'content-hash' so re-runs don't duplicate recorded content", async () => {
    write('src/a.ts', 'const a = 1;');

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    const opts = capture.mock.calls[0]?.[1] as { persist?: string; dedupe?: string } | undefined;
    expect(opts?.persist).toBe('with-findings');
    expect(opts?.dedupe).toBe('content-hash');
  });
});

describe('gitignored provenance', () => {
  it('stamps captures from gitignored files with metadata.gitignored and counts them', async () => {
    capture.mockResolvedValue({
      action: 'log',
      text: null,
      findings: [{ ruleId: 'secrets/x', severity: 'high', category: 'secret' }],
    });
    write('.gitignore', 'scratch.ts\n');
    write('scratch.ts', 'const local = 1;');
    write('src/app.ts', 'const app = 1;');

    const summary = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    const inputs = capturedInputs();
    const scratch = inputs.find((i) => i.metadata?.filePath?.endsWith('scratch.ts'));
    const app = inputs.find((i) => i.metadata?.filePath?.endsWith('app.ts'));
    expect(scratch?.metadata?.gitignored).toBe(true);
    // Omitted (not false) for tracked files.
    expect(app?.metadata?.gitignored).toBeUndefined();
    expect(summary.findings).toBe(2);
    expect(summary.gitignoredFindings).toBe(1);
  });
});

describe('scope key of each captured file', () => {
  // An scp-form remote's userinfo reads as an email address to a scanner, so
  // the fixtures build it from parts.
  const AT = String.fromCharCode(64);
  const gitUser = `git${AT}`;
  // A `.git` directory holding `gitConfig` at `dir`. An empty config is a
  // repository with no remote.
  function gitRepo(dir: string, gitConfig: string): void {
    mkdirSync(join(dir, '.git'), { recursive: true });
    writeFileSync(join(dir, '.git', 'config'), gitConfig);
  }
  const origin = (url: string): string => `[remote "origin"]\n\turl = ${url}\n`;
  // The capture of the one file named `name`. No fixture name in this describe
  // ends with another, so a basename finds its file whatever the separator.
  const inputOf = (name: string): CaptureInput | undefined =>
    capturedInputs().find((i) => i.metadata?.filePath?.endsWith(name));
  // Every directory the scan read a repository from, sorted.
  const reads = (): string[] =>
    vi
      .mocked(resolveRepoAttribution)
      .mock.calls.map(([cwd]) => cwd)
      .sort();

  it("keys every capture from a repository root by that repository's canonical key", async () => {
    gitRepo(tmp, origin(`${gitUser}github.com:acme/work.git`));
    write('src/work-a.ts', 'const workA = 1;');
    write('work-b.ts', 'const workB = 2;');

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(capturedInputs()).toHaveLength(2);
    expect(inputOf('work-a.ts')?.scopeKey).toBe('github.com/acme/work');
    expect(inputOf('work-b.ts')?.scopeKey).toBe('github.com/acme/work');
  });

  it('keys a scan root inside a repository by the repository around it', async () => {
    // The device-command scan passes the session's working directory, which
    // can be a package directory of a monorepo with no `.git` of its own.
    gitRepo(tmp, origin(`${gitUser}github.com:acme/work.git`));
    write('packages/api/src/api-a.ts', 'const api = 1;');
    const pkg = join(tmp, 'packages', 'api');

    await scanWorktree(config, { rootDir: pkg, sourceTool: 'claude-code' });

    expect(inputOf('api-a.ts')?.scopeKey).toBe('github.com/acme/work');
  });

  it('stamps no key from a root outside any repository', async () => {
    write('src/loose-a.ts', 'const loose = 1;');

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(capturedInputs()).toHaveLength(1);
    expect(capturedInputs()[0]).not.toHaveProperty('scopeKey');
  });

  it('stamps no key from a repository with no remote', async () => {
    gitRepo(tmp, '');
    write('src/local-a.ts', 'const local = 1;');

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(capturedInputs()).toHaveLength(1);
    expect(capturedInputs()[0]).not.toHaveProperty('scopeKey');
  });

  it("keys a nested clone's files by the clone's own remote, not the scan root's", async () => {
    // The walk skips a `.git` directory but descends into the directory that
    // holds one, so a personal clone kept inside a work checkout is scanned as
    // part of it.
    gitRepo(tmp, origin(`${gitUser}github.com:acme/work.git`));
    gitRepo(join(tmp, 'tools', 'mine'), origin('https://github.com/me/personal.git'));
    write('src/work-a.ts', 'const work = 1;');
    write('tools/helper-a.ts', 'const helper = 2;');
    write('tools/mine/mine-a.ts', 'const mineA = 3;');
    write('tools/mine/src/mine-b.ts', 'const mineB = 4;');

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(capturedInputs()).toHaveLength(4);
    expect(inputOf('mine-a.ts')?.scopeKey).toBe('github.com/me/personal');
    expect(inputOf('mine-b.ts')?.scopeKey).toBe('github.com/me/personal');
    // Beside the clone but not in it: still the root repository's file.
    expect(inputOf('helper-a.ts')?.scopeKey).toBe('github.com/acme/work');
    expect(inputOf('work-a.ts')?.scopeKey).toBe('github.com/acme/work');
  });

  it('keys a submodule by its own remote: a `.git` file marks a repository too', async () => {
    gitRepo(tmp, origin(`${gitUser}github.com:acme/work.git`));
    // A submodule checkout: its `.git` is a FILE pointing into the parent's
    // `.git/modules`, where the submodule's own config lives.
    const modules = join(tmp, '.git', 'modules', 'lib');
    mkdirSync(modules, { recursive: true });
    writeFileSync(join(modules, 'config'), origin('https://github.com/acme/lib.git'));
    write('lib/src/lib-a.ts', 'const lib = 1;');
    writeFileSync(join(tmp, 'lib', '.git'), 'gitdir: ../.git/modules/lib\n');
    write('src/app-a.ts', 'const app = 2;');

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(capturedInputs()).toHaveLength(2);
    expect(inputOf('lib-a.ts')?.scopeKey).toBe('github.com/acme/lib');
    expect(inputOf('app-a.ts')?.scopeKey).toBe('github.com/acme/work');
  });

  it("leaves a nested repository with no remote keyless, never the enclosing one's key", async () => {
    gitRepo(tmp, origin(`${gitUser}github.com:acme/work.git`));
    gitRepo(join(tmp, 'scratch'), '');
    write('scratch/notes/scratch-a.ts', 'const scratch = 1;');
    write('src/work-a.ts', 'const work = 2;');

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(capturedInputs()).toHaveLength(2);
    expect(inputOf('work-a.ts')?.scopeKey).toBe('github.com/acme/work');
    expect(inputOf('scratch-a.ts')).toBeDefined();
    expect(inputOf('scratch-a.ts')).not.toHaveProperty('scopeKey');
  });

  it('keys each discovered repository by its own remote, and a clone nested in one by its own', async () => {
    gitRepo(join(tmp, 'repo-a'), origin('https://github.com/acme/alpha.git'));
    gitRepo(join(tmp, 'repo-b'), origin(`${gitUser}github.com:me/personal.git`));
    // Discovery stops at repo-a's `.git`, so this clone is never listed as a
    // repository of its own: it is reached only by walking repo-a.
    gitRepo(join(tmp, 'repo-a', 'deps', 'fork'), origin('https://github.com/me/fork.git'));
    write('repo-a/src/alpha-a.ts', 'const alpha = 1;');
    write('repo-b/src/personal-b.ts', 'const personal = 2;');
    write('repo-a/deps/fork/fork-a.ts', 'const fork = 3;');

    const summary = await scanAllRepos(config, { searchRoots: [tmp], sourceTool: 'claude-code' });

    const repoDirs = summary.repos.map((r) => r.rootDir).sort();
    expect(repoDirs).toEqual([join(tmp, 'repo-a'), join(tmp, 'repo-b')].sort());
    expect(inputOf('fork-a.ts')?.scopeKey).toBe('github.com/me/fork');
    expect(inputOf('alpha-a.ts')?.scopeKey).toBe('github.com/acme/alpha');
    expect(inputOf('personal-b.ts')?.scopeKey).toBe('github.com/me/personal');
  });

  it("keys a nested clone's files by its own remote though the resolver once answered for that directory as an ordinary one", async () => {
    // The resolver remembers each directory by its path string for the life of
    // the process. Asked about `tools/mine` while it was an ordinary directory of
    // the work checkout, it remembered the checkout's answer under that string.
    // The directory then became a clone with another remote, and its files carry
    // the clone's key, not what the resolver remembered.
    gitRepo(tmp, origin(`${gitUser}github.com:acme/work.git`));
    const mine = join(tmp, 'tools', 'mine');
    mkdirSync(mine, { recursive: true });
    expect(resolveRepoAttribution(mine).scopeKey).toBe('github.com/acme/work');
    gitRepo(mine, origin('https://github.com/me/personal.git'));
    write('tools/mine/mine-a.ts', 'const mineA = 1;');
    // The precondition, checked as late as it can be: the resolver still answers
    // for this directory with the checkout's key though it now holds a clone.
    // Without it the case would pass whenever the memory happened to be gone.
    expect(resolveRepoAttribution(mine).scopeKey).toBe('github.com/acme/work');

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(inputOf('mine-a.ts')?.scopeKey).toBe('github.com/me/personal');
  });

  it("keys a scan root's files by its own remote though the resolver once answered for that directory as an ordinary one", async () => {
    // The same, for the scan root: a package directory of the work checkout that
    // the resolver answered for, and that is then cloned over with another remote.
    gitRepo(tmp, origin(`${gitUser}github.com:acme/work.git`));
    const pkg = join(tmp, 'packages', 'api');
    mkdirSync(pkg, { recursive: true });
    expect(resolveRepoAttribution(pkg).scopeKey).toBe('github.com/acme/work');
    gitRepo(pkg, origin('https://github.com/me/personal.git'));
    write('packages/api/src/api-a.ts', 'const api = 1;');
    // The precondition, checked as late as it can be: the resolver still answers
    // for this scan root with the checkout's key though it now holds a clone.
    // Without it the case would pass whenever the memory happened to be gone.
    expect(resolveRepoAttribution(pkg).scopeKey).toBe('github.com/acme/work');

    await scanWorktree(config, { rootDir: pkg, sourceTool: 'claude-code' });

    expect(inputOf('api-a.ts')?.scopeKey).toBe('github.com/me/personal');
  });

  it('reads each repository once per scan, however many of its files it captures', async () => {
    gitRepo(tmp, origin(`${gitUser}github.com:acme/work.git`));
    gitRepo(join(tmp, 'tools', 'mine'), origin('https://github.com/me/personal.git'));
    write('root-a.ts', 'const rootA = 1;');
    write('src/root-b.ts', 'const rootB = 2;');
    write('src/deep/root-c.ts', 'const rootC = 3;');
    write('tools/mine/mine-a.ts', 'const mineA = 4;');
    write('tools/mine/src/mine-b.ts', 'const mineB = 5;');

    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(capturedInputs()).toHaveLength(5);
    expect(reads()).toEqual([tmp, join(tmp, 'tools', 'mine')].sort());
  });

  it('reads each repository once on a re-run that skips every file unread, and rewrites no row', async () => {
    // A skipped file is not read, but the key it has now is compared with the one
    // its row recorded, so the repository around it is read once per scan,
    // however many files are skipped. The key is the same, so no row is rewritten.
    gitRepo(tmp, origin(`${gitUser}github.com:acme/work.git`));
    write('src/work-a.ts', 'const work = 1;');
    write('src/work-b.ts', 'const work = 2;');
    await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });
    // Each row names the repository's directory as well as its key.
    expect(recordedEntries().map((e) => e.scopeRoot)).toEqual([tmp, tmp]);
    scanLedger.mockResolvedValue(
      new Map(
        recordedEntries().map((e) => [
          e.path,
          {
            mtime: e.mtime,
            contentHash: e.contentHash,
            ...(e.scopeKey !== undefined ? { scopeKey: e.scopeKey } : {}),
            ...(e.scopeRoot !== undefined ? { scopeRoot: e.scopeRoot } : {}),
          },
        ]),
      ),
    );
    capture.mockClear();
    recordScanned.mockClear();
    vi.mocked(resolveRepoAttribution).mockClear();

    const summary = await scanWorktree(config, { rootDir: tmp, sourceTool: 'claude-code' });

    expect(summary.skipped).toBe(2);
    expect(capture).not.toHaveBeenCalled();
    expect(reads()).toEqual([tmp]);
    expect(recordedEntries()).toEqual([]);
  });
});
