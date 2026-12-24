import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { openLocalDatabase } from '@akasecurity/persistence';
import { handleCapture, resolveDataGateway } from '@akasecurity/plugin-runtime';
import type { DataGateway, PluginConfig } from '@akasecurity/plugin-sdk';
import { SetupHandoffOffer } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import {
  parseLiveKeyCount,
  parseSurfacedCount,
  runFirstRun,
  runFirstRunFailOpen,
  storeUnavailable,
} from '../src/firstrun-core.ts';
import { readPostureBlock } from '../src/posture.ts';
import { readFrameJsonBlock } from '../src/setup-frame-json.ts';
import { parseSurface } from '../src/setup-show.ts';
import { readRegisteredSkills } from '../src/skills-registry.ts';

// Composed at runtime so the repo's own secret scanning doesn't flag this file.
const AWS_EXAMPLE_KEY = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
// Composed for the same reason — a literal address would be redacted on write.
const PII_EMAIL = ['jane.doe', 'example.com'].join('@');

// The skill names the shipped plugin registers (each skills/<dir>/SKILL.md's
// frontmatter `name:`), read from disk so the Try line is checked against the
// skills that actually resolve when invoked.
const REGISTERED = new Set(readRegisteredSkills());

function config(dataDir: string): PluginConfig {
  return {
    settings: {
      specVersion: 3,
      runMode: 'standalone',
      policy: 'redact',
      historicalAccess: 'session-only',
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

describe('parseSurfacedCount', () => {
  it('reads a non-negative integer from --surfaced', () => {
    expect(parseSurfacedCount(['--surfaced', '3'])).toBe(3);
    expect(parseSurfacedCount(['--surfaced', '0'])).toBe(0);
  });

  it('returns undefined when the flag is absent or malformed — never a fabricated count', () => {
    expect(parseSurfacedCount([])).toBeUndefined();
    expect(parseSurfacedCount(['--surfaced'])).toBeUndefined();
    expect(parseSurfacedCount(['--surfaced', 'lots'])).toBeUndefined();
    expect(parseSurfacedCount(['--surfaced', '-1'])).toBeUndefined();
    expect(parseSurfacedCount(['--surfaced', '2.5'])).toBeUndefined();
  });
});

describe('the note for a store that cannot be read', () => {
  async function note(hooks: 'running' | 'missing'): Promise<string> {
    const out: string[] = [];
    await runFirstRunFailOpen({
      argv: [],
      gateway: {
        healthSummary: () => Promise.reject(new Error('unreadable')),
        recentFindings: () => Promise.reject(new Error('unreadable')),
      } as unknown as DataGateway,
      hooks,
      readPosture: () => Promise.resolve(''),
      stdout: (s) => out.push(s),
    });
    return out.join('');
  }

  it('still says when the hooks are not running', async () => {
    expect(await note('missing')).toContain("aka-antigravity's PreToolUse hook left no mark");
  });

  it('says nothing about them when they are', async () => {
    const out = await note('running');
    expect(out).not.toBe('');
    expect(out).not.toContain('aka-antigravity');
  });
});

describe('parseLiveKeyCount', () => {
  it('reads a non-negative integer from --live-keys', () => {
    expect(parseLiveKeyCount(['--live-keys', '3'])).toBe(3);
    expect(parseLiveKeyCount(['--live-keys', '0'])).toBe(0);
  });

  it('defaults to 0 when the flag is absent or malformed — the remediation gate stays shut', () => {
    expect(parseLiveKeyCount([])).toBe(0);
    expect(parseLiveKeyCount(['--surfaced', '3'])).toBe(0);
    expect(parseLiveKeyCount(['--live-keys'])).toBe(0);
    expect(parseLiveKeyCount(['--live-keys', 'lots'])).toBe(0);
    expect(parseLiveKeyCount(['--live-keys', '-1'])).toBe(0);
    expect(parseLiveKeyCount(['--live-keys', '2.5'])).toBe(0);
  });
});

describe('runFirstRun — emits the handoff-offer payload alongside the card', () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'aka-firstrun-'));
  });
  afterEach(() => {
    removeTree(dir);
  });

  async function seedAndRun(argv: readonly string[]): Promise<string> {
    const cfg = config(dir);
    // Seed through the real write path so the card's stats trace to real data.
    await handleCapture(
      { kind: 'prompt', sourceTool: 'antigravity', text: `here is a key ${AWS_EXAMPLE_KEY}` },
      cfg,
    );
    const gateway = resolveDataGateway(cfg);
    const out: string[] = [];
    try {
      await runFirstRun({
        hooks: 'running',
        argv,
        gateway,
        readPosture: () => readPostureBlock(() => openLocalDatabase(cfg.dataDir)),
        stdout: (s) => out.push(s),
      });
    } finally {
      await gateway.close();
    }
    return out.join('');
  }

  it('composes the chain-entry offer alongside the dashboard handoff when live keys surfaced', async () => {
    // 3 surfaced important findings, 2 of them live-key secrets.
    const blob = await seedAndRun(['--surfaced', '3', '--live-keys', '2']);

    // Additive: the human-readable install card is still present (not replaced).
    // A surfaced count means a scan ran — the scan-path heading + divider.
    expect(blob).toContain("You're all set — tuned to this machine.");
    expect(blob).toContain('First scan complete');

    const payload = readFrameJsonBlock(blob);
    const parsed = SetupHandoffOffer.safeParse(payload);
    expect(parsed.success).toBe(true);
    if (!parsed.success) return;

    // 'M worth a look' is the surfaced/important count threaded in from the
    // calibration preview — NOT the whole-store finding total (1 finding was seeded).
    expect(parsed.data.worthALook).toBe(3);
    // The live-key count is the narrower secret subset that gated the offer.
    expect(parsed.data.liveKeys).toBe(2);
    // The chain-entry offer composes with — never replaces — the dashboard
    // handoff: Open dashboard + Not now stay reachable exactly as on the
    // no-findings branch (the dashboard handoff does not regress).
    expect(parsed.data.options).toEqual([
      { id: 'enter-remediation', label: 'Review leaked keys' },
      { id: 'open-dashboard', label: 'Open dashboard' },
      { id: 'not-now', label: 'Not now' },
    ]);
  });

  it('offers no remediation when important findings surfaced but zero live keys (negative branch)', async () => {
    // The divergent case: 3 surfaced important findings, none of them live-key
    // secrets (--live-keys 0). The gate is the live-key count, NOT the
    // all-category surfaced count, so no remediation is offered even though
    // worthALook > 0.
    const blob = await seedAndRun(['--surfaced', '3', '--live-keys', '0']);

    const payload = readFrameJsonBlock(blob);
    const parsed = SetupHandoffOffer.safeParse(payload);
    expect(parsed.success).toBe(true);
    if (!parsed.success) return;

    expect(parsed.data.worthALook).toBe(3);
    // No live keys → no chain entry: only the dashboard handoff, unchanged from
    // the no-findings shape ('never otherwise').
    expect(parsed.data.options).toEqual([
      { id: 'open-dashboard', label: 'Open dashboard' },
      { id: 'not-now', label: 'Not now' },
    ]);
  });

  it('offers the plain dashboard handoff (no chain entry) when zero live keys surfaced', async () => {
    const blob = await seedAndRun(['--surfaced', '0']);

    const payload = readFrameJsonBlock(blob);
    const parsed = SetupHandoffOffer.safeParse(payload);
    expect(parsed.success).toBe(true);
    if (!parsed.success) return;

    expect(parsed.data.worthALook).toBe(0);
    // No remediation offered: only the dashboard handoff, unchanged from
    // the no-findings shape.
    expect(parsed.data.options).toEqual([
      { id: 'open-dashboard', label: 'Open dashboard' },
      { id: 'not-now', label: 'Not now' },
    ]);
  });

  it('omits the handoff payload (never fabricates one) when no surfaced count is supplied', async () => {
    const blob = await seedAndRun([]);

    // The card still renders — only the machine-readable payload is withheld.
    // No --surfaced means no scan ran — the floor-path heading + divider.
    expect(blob).toContain("I've started you on safe defaults");
    expect(blob).toContain('Safe defaults in place');
    expect(readFrameJsonBlock(blob)).toBeUndefined();
  });

  it('degrades honestly over an empty store (no scanned findings) — omits the handoff payload, no fabricated count', async () => {
    // No capture seeded: the store holds no scanned findings (the no-scan /
    // found-nothing state). Running with no --surfaced must degrade honestly.
    const cfg = config(dir);
    const gateway = resolveDataGateway(cfg);
    const out: string[] = [];
    try {
      await runFirstRun({
        hooks: 'running',
        argv: [],
        gateway,
        readPosture: () => readPostureBlock(() => openLocalDatabase(cfg.dataDir)),
        stdout: (s) => out.push(s),
      });
    } finally {
      await gateway.close();
    }
    const blob = out.join('');

    // The install card still renders as a tidy success state, on the floor-path
    // heading — no --surfaced was passed, so no scan ran…
    expect(blob).toContain("I've started you on safe defaults");
    // …with an honest empty-state stats line, never a fabricated scan tally…
    expect(blob).toContain("you're starting clean");
    expect(blob).not.toContain('worth a look');
    // …and the machine-readable handoff payload is withheld, never fabricated.
    expect(readFrameJsonBlock(blob)).toBeUndefined();
  });

  it('omits only the Posture section (rest of the card renders) when opening the posture store throws', async () => {
    const cfg = config(dir);
    await handleCapture(
      { kind: 'prompt', sourceTool: 'antigravity', text: `here is a key ${AWS_EXAMPLE_KEY}` },
      cfg,
    );
    const gateway = resolveDataGateway(cfg);
    const out: string[] = [];
    try {
      await runFirstRun({
        hooks: 'running',
        argv: ['--surfaced', '2'],
        gateway,
        // The posture opener throws (unopenable store). It degrades identically
        // to a read fault: only the Posture section is hidden.
        readPosture: () =>
          readPostureBlock(() => {
            throw new Error('cannot open database');
          }),
        stdout: (s) => out.push(s),
      });
    } finally {
      await gateway.close();
    }
    const blob = out.join('');

    // The rest of the install card still renders over the live gateway, on the
    // scan-path heading — --surfaced was passed, so a scan ran…
    expect(blob).toContain("You're all set — tuned to this machine.");
    expect(blob).toContain('First scan complete');
    expect(blob).toContain('detections');
    // …and the handoff payload is still emitted.
    expect(SetupHandoffOffer.safeParse(readFrameJsonBlock(blob)).success).toBe(true);
    // …but the Posture section is omitted, not collapsed into the fail-open note.
    expect(blob).not.toContain('Posture');
    expect(blob).not.toContain("I couldn't check my records just now");
  });

  it('carries no raw detected value into the emitted frame block', async () => {
    const blob = await seedAndRun(['--surfaced', '2']);
    expect(blob).toContain('<<<AKA_FRAME_JSON');
    expect(JSON.stringify(readFrameJsonBlock(blob))).not.toContain(AWS_EXAMPLE_KEY);
    // The card masks matches, so the raw key never appears anywhere on stdout.
    expect(blob).not.toContain(AWS_EXAMPLE_KEY);
  });

  it('install summary is a SHOW region; the handoff payload stays a frame', async () => {
    const blob = await seedAndRun(['--surfaced', '2', '--live-keys', '1']);
    const surface = parseSurface(blob);
    // The install card (its "Health N/100" line) is relayed verbatim as a SHOW region.
    expect(surface.shows.some((s) => s.includes('Health'))).toBe(true);
    // The handoff payload stays a machine-only FRAME, never shown.
    expect(surface.frames).toHaveLength(1);
    // The card text never leaks into the untagged status remainder.
    expect(surface.status).not.toContain('Health');
  });

  it('card stats trace to the seeded store, never a fixed literal', async () => {
    const cfg = config(dir);
    // Two distinct sensitive findings through the real write path: a critical
    // secret and a medium PII match — two categories, two findings.
    await handleCapture(
      { kind: 'prompt', sourceTool: 'antigravity', text: `here is a key ${AWS_EXAMPLE_KEY}` },
      cfg,
    );
    await handleCapture(
      { kind: 'prompt', sourceTool: 'antigravity', text: `contact ${PII_EMAIL}` },
      cfg,
    );

    const gateway = resolveDataGateway(cfg);
    const out: string[] = [];
    let summaryFindings: number;
    try {
      // Read back what the store actually holds so the assertion is a genuine
      // trace (card number === store number), not a hardcoded expectation.
      summaryFindings = (await gateway.healthSummary()).findings;
      await runFirstRun({
        hooks: 'running',
        argv: [],
        gateway,
        readPosture: () => readPostureBlock(() => openLocalDatabase(cfg.dataDir)),
        stdout: (s) => out.push(s),
      });
    } finally {
      await gateway.close();
    }
    const blob = out.join('');

    // The 'N detections' stat is the real whole-store total, not the render-unit
    // fixture's literal.
    expect(summaryFindings).toBe(2);
    expect(blob).toContain(`${String(summaryFindings)} detections`);
    expect(blob).not.toContain('142 detections');
    // 'recommendations' mirrors the aka-recommend skill over the real findings:
    // one per category (secret + pii) → 2.
    expect(blob).toContain('2 recommendations');
    // 'Health' is the derived score over the real summary, rendered out of 100 —
    // never a fixed 82/100 sample.
    expect(blob).toMatch(/Health \d+\/100/);
    expect(blob).not.toContain('82/100');
    // Every skill the rendered Try line names is one the shipped plugin
    // registers — a subset-of-registry check, not a hardcoded skill snapshot.
    const tryLine = blob.split('\n').find((l) => l.includes('Try:'));
    expect(tryLine).toBeDefined();
    const named = tryLine?.match(/aka-[a-z]+/g) ?? [];
    // The line actually names skills (a vacuous empty match must not pass).
    expect(named.length).toBeGreaterThan(0);
    for (const skill of named) {
      expect(REGISTERED.has(skill)).toBe(true);
    }
  });
});

describe('runFirstRunFailOpen — degrades to the store-unavailable note on a store-read failure', () => {
  it('writes the honest note instead of throwing when the gateway read fails', async () => {
    const out: string[] = [];
    // A gateway whose store reads fail (missing / corrupt / locked db). runFirstRun
    // throws on a read failure; the fail-open wrapper must catch it and substitute
    // the honest note so no error escapes to break the Antigravity session.
    const failingGateway = {
      healthSummary: () =>
        Promise.reject(new Error('SQLITE_CORRUPT: database disk image is malformed')),
      recentFindings: () => Promise.reject(new Error('SQLITE_CORRUPT')),
      close: () => Promise.resolve(),
    } as unknown as DataGateway;

    let threw: unknown;
    try {
      await runFirstRunFailOpen({
        argv: ['--surfaced', '2'],
        gateway: failingGateway,
        readPosture: () => Promise.resolve(''),
        stdout: (s) => out.push(s),
      });
    } catch (e) {
      threw = e;
    }
    const blob = out.join('');

    // Fail-open: no throw escaped, and the honest store-unavailable note stands in.
    expect(threw).toBeUndefined();
    expect(blob).toContain("I couldn't check my records just now");
    // No fabricated card: the install card's stats never rendered over a dead store.
    expect(blob).not.toContain('installed');

    // The note is relayed as a SHOW region, not left in the untagged status remainder.
    const surface = parseSurface(blob);
    expect(surface.shows.some((s) => s.includes("I couldn't check my records just now"))).toBe(
      true,
    );
    expect(surface.status).not.toContain("I couldn't check my records just now");
  });
});

describe('storeUnavailable', () => {
  const PROMISE = "I'll fill in as you work";

  it('does not take the hook to be running when no state is given', () => {
    expect(storeUnavailable()).toContain('Could not check whether Antigravity runs');
    expect(storeUnavailable()).not.toContain(PROMISE);
  });

  it('promises to fill in only when the hook is running', () => {
    expect(storeUnavailable('running')).toContain(PROMISE);
    for (const state of ['missing', 'unknown'] as const) {
      expect(storeUnavailable(state)).toContain("I couldn't check my records just now");
      expect(storeUnavailable(state)).not.toContain(PROMISE);
    }
  });
});
