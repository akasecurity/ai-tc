import { randomUUID } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { openLocalDatabase } from '@akasecurity/persistence';
import { handleCapture, resolveDataGateway } from '@akasecurity/plugin-runtime';
import type { FindingView, HealthSummary, PluginConfig } from '@akasecurity/plugin-sdk';
import {
  buildRecommendations as sdkBuildRecommendations,
  severityFloorPosture,
} from '@akasecurity/plugin-sdk';
import type {
  BuiltinPolicyId,
  DetectionCategory,
  DetectionListItem,
  WebCaptureStatus,
  WebSourceTool,
} from '@akasecurity/schema';
import {
  BUILTIN_POLICIES,
  CATEGORY_EXPRESSIBLE_IDS,
  CATEGORY_INEXPRESSIBLE_IDS,
  DEFAULT_PACK_POLICY_ID,
  KNOWN_BUILTIN_IDS,
  SetupHandoffOffer,
  toCaptureStatusAttributes,
} from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import {
  buildHandoffOffer,
  buildHealthReport,
  buildRecommendations,
  RE_TUNE_HINT,
  renderAdjustConfirm,
  renderApplied,
  renderCategoriesTuned,
  renderDetections,
  renderFindings,
  renderFirstRun,
  renderHealth,
  renderPosture,
  renderPostureGrid,
  renderRecommend,
  renderRecommendedPosture,
  renderStartLight,
  renderStatusLine,
  runQuery,
  topFindings,
} from '../src/render.ts';
import { readRegisteredSkills } from '../src/skills-registry.ts';

function finding(overrides: Partial<FindingView> = {}): FindingView {
  return {
    id: randomUUID(),
    eventId: randomUUID(),
    ruleId: 'secrets/aws-access-key',
    category: 'secret',
    severity: 'critical',
    maskedMatch: 'AKIA…MPLE',
    actionTaken: 'block',
    confidence: 0.9,
    occurredAt: '2026-06-19T11:14:53.000Z',
    sourceTool: 'antigravity',
    kind: 'prompt',
    ...overrides,
  };
}

describe('buildRecommendations', () => {
  it('re-exports the shared rollup rather than holding a second copy', () => {
    // What this module still owes is the WIRING: that its re-export names the one
    // shared implementation rather than a second copy of it. The rollup's own
    // behaviour — the label counting the NAMED rule while the rank follows category
    // volume — is asserted against that implementation in
    // `packages/schema/test/security/recommendations.test.ts`. Restating it here
    // would re-run schema's suite through a re-export, and a plugin that had drifted
    // back to a local copy would go green on it, which is the defect the move
    // removed.
    expect(buildRecommendations).toBe(sdkBuildRecommendations);
  });
});

describe('renderPosture', () => {
  it('lists each category with its action, aligned', () => {
    const out = renderPosture([
      { category: 'secret', action: 'warn' },
      { category: 'code_context', action: 'log' },
    ]);
    expect(out).toContain('secret');
    expect(out).toContain('warn');
    expect(out).toContain('code_context');
    // 'log' (ActionTaken) surfaces to the user as 'monitor'
    expect(out).toContain('monitor');
    expect(out).not.toMatch(/\blog\b/);
  });

  it('orders rows canonically regardless of input order', () => {
    // Rows arrive in whatever order the store returned them; the card must
    // render in the schema's canonical category order so it stays stable.
    const out = renderPosture([
      { category: 'code_context', action: 'monitor' },
      { category: 'secret', action: 'warn' },
      { category: 'pii', action: 'warn' },
      { category: 'financial', action: 'monitor' },
    ]);
    const order = out.split('\n').map((line) => line.trim().split(/\s+/)[0]);
    expect(order).toEqual(['pii', 'financial', 'secret', 'code_context']);
  });
});

describe('renderRecommendedPosture — condensed recommended view', () => {
  it('shows each pack with its recommended level, compact and in canonical order', () => {
    const out = renderRecommendedPosture(severityFloorPosture());
    // One compact row per pack — the recommended level, not the full 8×4 grid of
    // every level (that is the start-light branch's table).
    const packs = out
      .split('\n')
      .filter((line) => line.trim() !== '')
      .map((line) => line.trim().split(/\s+/)[0]);
    expect(packs).toEqual([
      'pii',
      'financial',
      'secret',
      'phi',
      'code_context',
      'code_flaw',
      'custom',
      'config',
    ]);
    // The recommendation: sensitive packs surface (warn); observe-only packs
    // monitor. Palette vocabulary only — no DB 'log' leaks through.
    expect(out).not.toMatch(/\blog\b/);
    expect(out).not.toMatch(/\bblock\b/);
    // The whole block, so a layout/copy regression is caught as a snapshot diff.
    expect(out).toMatchInlineSnapshot(`
      "  pii           warn
        financial     warn
        secret        warn
        phi           warn
        code_context  monitor
        code_flaw     warn
        custom        warn
        config        monitor"
    `);
  });

  it('renders whatever recommended map it is handed (no hardcoded levels)', () => {
    const out = renderRecommendedPosture({
      secret: 'block',
      pii: 'redact',
      financial: 'warn',
      phi: 'warn',
      code_context: 'monitor',
      code_flaw: 'warn',
      custom: 'warn',
      config: 'monitor',
    });
    expect(out).toContain('secret');
    expect(out).toContain('block');
    expect(out).toContain('redact');
  });
});

describe('renderPostureGrid — full 8×4 posture matrix', () => {
  // The eight packs, in the schema's canonical category order — the same order
  // renderPosture/renderRecommendedPosture use, and the order the grid must lock.
  const CANONICAL = [
    'pii',
    'financial',
    'secret',
    'phi',
    'code_context',
    'code_flaw',
    'custom',
    'config',
  ];

  it('lays every pack against all four levels, marks the chosen one, in canonical order', () => {
    const out = renderPostureGrid(severityFloorPosture());

    // Every pack renders, once, in canonical category order (header and rule
    // lines excluded by keeping only rows whose first token is a known pack).
    const packs = out
      .split('\n')
      .map((line) => line.trim().split(/\s+/)[0])
      .filter((tok): tok is string => tok !== undefined && CANONICAL.includes(tok));
    expect(packs).toEqual(CANONICAL);

    // Every level this axis can HOLD heads the grid — palette vocabulary only,
    // never the DB action forms 'log'/'allow'. Derived from
    // CATEGORY_EXPRESSIBLE_IDS rather than the full catalog: this grid is keyed
    // by DetectionCategory, and that axis cannot store a reversible archetype,
    // so sourcing it from BUILTIN_ORDER offered a column that can never be
    // marked.
    for (const level of CATEGORY_EXPRESSIBLE_IDS) expect(out).toContain(level.toUpperCase());
    expect(out).not.toMatch(/\blog\b/);
    expect(out).not.toMatch(/\ballow\b/);
    // And no column this axis cannot mark: an offered level that can never be
    // chosen is worse than an absent one.
    for (const absent of CATEGORY_INEXPRESSIBLE_IDS) {
      expect(out, `${absent} cannot be stored per category`).not.toContain(absent.toUpperCase());
    }

    // The whole 8×4 grid, so a layout regression is caught as a snapshot diff.
    // Feeding the default posture map, the mark sits in monitor for the observe-only
    // packs (code_context, config) and in warn for the rest.
    expect(out).toMatchInlineSnapshot(`
      "  CATEGORY       MONITOR   WARN   REDACT   BLOCK
        ────────────   ───────   ────   ──────   ─────
        pii                      ●                    
        financial                ●                    
        secret                   ●                    
        phi                      ●                    
        code_context   ●                              
        code_flaw                ●                    
        custom                   ●                    
        config         ●                              "
    `);
  });
});

describe('renderStartLight — start-light card', () => {
  // The eight packs in canonical category order — the order the embedded grid and
  // the per-pack rationale block must both follow.
  const CANONICAL = [
    'pii',
    'financial',
    'secret',
    'phi',
    'code_context',
    'code_flaw',
    'custom',
    'config',
  ];
  const posture = severityFloorPosture();

  it('leads with the start-light heading', () => {
    expect(renderStartLight(posture)).toContain('Starting light — your detection categories');
  });

  it('embeds the full 8×4 default posture grid, composed from the shared primitive', () => {
    // The card composes renderPostureGrid seeded with the default posture, so a grid
    // layout regression surfaces here too, not only in renderPostureGrid's own test.
    expect(renderStartLight(posture)).toContain(renderPostureGrid(posture));
  });

  it('carries a per-pack rationale line for every pack, never omitted or placeholdered', () => {
    const out = renderStartLight(posture);
    for (const pack of CANONICAL) {
      // A rationale line names the pack, its default level, then a non-empty reason.
      const line = out.split('\n').find((l) => l.trim().startsWith(`${pack} —`));
      expect(line, `rationale line for ${pack}`).toBeTruthy();
      const reason = (line ?? '').split(':').slice(1).join(':').trim();
      expect(reason.length, `rationale text for ${pack}`).toBeGreaterThan(0);
      expect(reason, `rationale for ${pack} is not a placeholder`).not.toMatch(
        /todo|tbd|placeholder|…|xxx/i,
      );
    }
  });

  it('closes with the re-tune hint, single-sourced from RE_TUNE_HINT', () => {
    // The exported constant is what the setup skill's prose and the applied-frame
    // copy single-source.
    expect(RE_TUNE_HINT).toBe('Re-tune anytime with the aka-setup skill or the dashboard');
    expect(renderStartLight(posture)).toContain(RE_TUNE_HINT);
  });

  it('matches the whole-card snapshot so copy/layout regressions surface', () => {
    expect(renderStartLight(posture)).toMatchInlineSnapshot(`
      "● Starting light — your detection categories

        For now, each detection category starts at a careful default. Run the aka-setup skill whenever you like and I'll tune these from Antigravity's recent work.

        CATEGORY       MONITOR   WARN   REDACT   BLOCK
        ────────────   ───────   ────   ──────   ─────
        pii                      ●                    
        financial                ●                    
        secret                   ●                    
        phi                      ●                    
        code_context   ●                              
        code_flaw                ●                    
        custom                   ●                    
        config         ●                              

        pii — warn: personal data carries real obligations, so I surface it before it moves.
        financial — warn: card and account numbers are sensitive by default, so these come to you.
        secret — warn: keys and credentials are the costliest thing to lose, so I bring those straight to you.
        phi — warn: health information is regulated wherever it lands, so I flag it for your call.
        code_context — monitor: proprietary code context is common and mostly benign, so I watch quietly and keep the record.
        code_flaw — warn: an insecure pattern is worth a look before it ships, so I raise it.
        custom — warn: your own policy matches start surfaced so nothing you care about slips by unseen.
        config — monitor: config values are noisy, so I keep an eye on them without notifying you.

        Re-tune anytime with the aka-setup skill or the dashboard"
    `);
  });
});

describe('renderAdjustConfirm — adjust-confirm table', () => {
  // The eight packs in canonical category order — the order the confirm table
  // rows must follow, recommended and yours side by side on each.
  const CANONICAL = [
    'pii',
    'financial',
    'secret',
    'phi',
    'code_context',
    'code_flaw',
    'custom',
    'config',
  ];
  const recommended = severityFloorPosture();
  // The user's chosen posture: the recommended base with two packs overridden
  // (secret warn→redact, config monitor→warn), the other six kept as recommended.
  const chosen: Partial<Record<DetectionCategory, BuiltinPolicyId>> = {
    ...recommended,
    secret: 'redact',
    config: 'warn',
  };

  it("heads a three-column 'category │ recommended │ yours' table", () => {
    // Built from present.ts table(), which uppercases the column headers.
    const out = renderAdjustConfirm(recommended, chosen);
    expect(out).toContain('CATEGORY');
    expect(out).toContain('RECOMMENDED');
    expect(out).toContain('YOURS');
  });

  it('lays one row per pack in canonical order, recommended beside yours', () => {
    const out = renderAdjustConfirm(recommended, chosen);
    const order = out
      .split('\n')
      .map((l) => l.trim().split(/\s+/)[0])
      .filter((tok): tok is string => tok !== undefined && CANONICAL.includes(tok));
    expect(order).toEqual(CANONICAL);

    // Both columns are visible on every row: a changed pack shows a different
    // 'yours' value, an unchanged pack repeats the recommended level.
    const row = (pack: string): string[] =>
      (out.split('\n').find((l) => l.trim().startsWith(`${pack} `)) ?? '').trim().split(/\s+/);
    // secret: recommended warn, yours redact (changed).
    expect(row('secret')).toEqual(['secret', 'warn', 'redact']);
    // config: recommended monitor, yours warn (changed).
    expect(row('config')).toEqual(['config', 'monitor', 'warn']);
    // pii: unchanged — recommended and yours both warn, both columns present.
    expect(row('pii')).toEqual(['pii', 'warn', 'warn']);
  });

  // The adjust fork writes posture just like the confirm spine, so it must flag an
  // enforcement downgrade the same way — a pack hardened out of band can otherwise
  // be lowered here with nothing shown to the user.
  describe('downgrade guard against the stored posture', () => {
    it('appends the downgrade footer when a pick ranks below the stored action', () => {
      // The store holds 'secret' at block; the user picks redact.
      const out = renderAdjustConfirm(recommended, chosen, { secret: 'block' });
      expect(out).toContain('Heads up — this would lower 1 detection level (secret) below');
    });

    it('names every lowered detection category and pluralizes the count', () => {
      const out = renderAdjustConfirm(recommended, chosen, {
        secret: 'block',
        config: 'redact',
      });
      expect(out).toContain(
        'Heads up — this would lower 2 detection levels (secret, config) below',
      );
    });

    it('stays silent when every pick is the same or stronger than the stored action', () => {
      // secret: stored warn -> picked redact (stronger). config: stored log
      // ('monitor') -> picked warn (stronger).
      const out = renderAdjustConfirm(recommended, chosen, { secret: 'warn', config: 'log' });
      expect(out).not.toContain('WARNING');
    });

    it('has no baseline to compare against when current is omitted', () => {
      expect(renderAdjustConfirm(recommended, chosen)).not.toContain('WARNING');
    });
  });

  it('carries the adjust copy and the shared re-tune hint', () => {
    const out = renderAdjustConfirm(recommended, chosen);
    expect(out).toContain("I'll keep the rest as recommended");
    // The re-tune pointer to the deep-tuning surface is single-sourced.
    expect(out).toContain(RE_TUNE_HINT);
  });

  it('matches the whole-card snapshot so copy/layout regressions surface', () => {
    expect(renderAdjustConfirm(recommended, chosen)).toMatchInlineSnapshot(`
      "● Adjust — set the detection categories you want, keep the rest

        CATEGORY       RECOMMENDED   YOURS  
        ────────────   ───────────   ───────
        pii            warn          warn   
        financial      warn          warn   
        secret         warn          redact 
        phi            warn          warn   
        code_context   monitor       monitor
        code_flaw      warn          warn   
        custom         warn          warn   
        config         monitor       warn   

        I'll keep the rest as recommended.

        Re-tune anytime with the aka-setup skill or the dashboard"
    `);
  });
});

describe('renderApplied — applying confirmation', () => {
  // The installed skill registry, resolved the way the shipped caller does and
  // threaded into the pure renderer so the Ready line's curated set is validated
  // against the skills the plugin actually registers.
  const REGISTRY = readRegisteredSkills();
  const REGISTERED = new Set(REGISTRY);

  it('templates the real dismissed count and confirms the tuned category count', () => {
    const out = renderApplied(8, 12, REGISTRY);
    expect(out).toContain('✓ Set all 8 detection categories');
    expect(out).toContain('set aside 12 routine results');
    // N is templated from the real count — a different value flows straight
    // through, never a baked-in literal.
    expect(renderApplied(8, 3, REGISTRY)).toContain('set aside 3 routine results');
    // Singular is grammatical when exactly one routine result was set aside.
    expect(renderApplied(8, 1, REGISTRY)).toContain('set aside 1 routine result');
    expect(renderApplied(8, 1, REGISTRY)).not.toContain('1 routine results');
    // The tuned count is threaded too, not hardcoded to 8.
    expect(renderApplied(5, 3, REGISTRY)).toContain('✓ Set all 5 detection categories');
  });

  it('renders an honest empty-state when nothing routine was set aside', () => {
    const out = renderApplied(8, 0, REGISTRY);
    expect(out).toContain('✓ Set all 8 detection categories');
    // No fabricated 'set aside 0 routine results' — honest copy instead.
    expect(out).not.toContain('set aside 0');
    expect(out).toContain('nothing routine to set aside');
  });

  it('the Ready line names only skills the plugin actually registers, by their declared names', () => {
    const ready = (renderApplied(8, 5, REGISTRY).split('Ready:')[1] ?? '').trim();
    const named = ready.match(/aka-[a-z]+/g) ?? [];
    // The line actually names skills (guards against an empty match passing).
    expect(named.length).toBeGreaterThan(0);
    for (const skill of named) {
      // The plugin registers each skill under the name its SKILL.md frontmatter
      // declares — the form the user invokes it by. The named skill must be a
      // real registered one (never a hardcoded copy).
      expect(REGISTERED.has(skill)).toBe(true);
    }
  });

  it('builds the Ready line through the registry mechanism — an unregistered curated skill throws', () => {
    // The Ready line's curated set is validated against the registry, not
    // free-printed: a registry missing one of its curated skills fails loud
    // rather than rendering a call-to-action the user cannot invoke.
    const withoutHealth = REGISTRY.filter((s) => s !== 'aka-health');
    expect(() => renderApplied(8, 5, withoutHealth)).toThrow(/aka-health/);
  });

  it("reads '✓ Set all 8 detection categories' from the real 8-pack the posture writer wrote", () => {
    // onboard.ts feeds its confirmation the size of the posture it actually
    // wrote: renderCategoriesTuned(Object.keys(posture).length). Drive that with
    // the real recommended map so the '8' is the true pack count, not a
    // literal — this is the segment that composes into the applying-confirmation line.
    const packCount = Object.keys(severityFloorPosture()).length;
    expect(packCount).toBe(8);
    expect(renderCategoriesTuned(packCount)).toBe('✓ Set all 8 detection categories');
    // Same phrase renderApplied composes — single-sourced, so the two can't drift.
    expect(renderApplied(packCount, 5, REGISTRY)).toContain(renderCategoriesTuned(packCount));
  });
});

describe('renderFirstRun — installed card', () => {
  // The skill names the shipped plugin registers — the Try line must never
  // outrun this set, since a named skill with no matching SKILL.md would not
  // resolve when the user invokes it. Read from disk (never a hardcoded copy)
  // so a renamed or removed skill is caught here.
  const REGISTRY = readRegisteredSkills();
  const REGISTERED = new Set(REGISTRY);

  const populated = (over: Partial<Parameters<typeof renderFirstRun>[0]> = {}): string =>
    renderFirstRun(
      {
        hooks: 'running',
        calibration: 'scan',
        posture: renderPosture([
          { category: 'secret', action: 'redact' },
          { category: 'code_context', action: 'log' },
        ]),
        health: 72,
        findings: 142,
        recommendations: 6,
        worthALook: 2,
        topFindings: [
          finding({
            ruleId: 'secrets/aws-access-key',
            category: 'secret',
            severity: 'critical',
          }),
        ],
        ...over,
      },
      REGISTRY,
    );

  it('scan path: heading reads "You\'re all set — tuned to this machine."', () => {
    const out = populated({ calibration: 'scan' });
    expect(out).toContain("✓ You're all set — tuned to this machine.");
    // The floor-path heading never leaks onto the scan path.
    expect(out).not.toContain('safe defaults');
  });

  it('scan path: divider reads "First scan complete"', () => {
    const out = populated({ calibration: 'scan' });
    expect(out).toContain('First scan complete');
    expect(out).not.toContain('Safe defaults in place');
  });

  it('floor path: heading reads the cause-neutral no-scan fallback copy', () => {
    const out = populated({ calibration: 'floor' });
    expect(out).toContain(
      "✓ You're all set — I've started you on safe defaults. Rerun the aka-setup skill anytime to calibrate from Antigravity's activity.",
    );
    // The scan-path heading never leaks onto the floor path.
    expect(out).not.toContain('tuned to this machine');
  });

  it('floor path: divider reads "Safe defaults in place" (no scan ran)', () => {
    const out = populated({ calibration: 'floor' });
    expect(out).toContain('Safe defaults in place');
    expect(out).not.toContain('First scan complete');
  });

  it('stats line templates the real health · detections · recommendations, never a fixed literal', () => {
    const out = populated();
    expect(out).toContain('Health 72/100');
    expect(out).toContain('142 detections');
    expect(out).toContain('6 recommendations');
    // A different set of real values flows straight through — proof it is
    // templated over the store, not a baked-in literal.
    const other = populated({ health: 91, findings: 3, recommendations: 1 });
    expect(other).toContain('Health 91/100');
    expect(other).toContain('3 detections');
    expect(other).toContain('1 recommendations');
    // The fixed sample numbers never appear.
    expect(out).not.toContain('82/100');
    expect(out).not.toContain('40 findings');
  });

  it('scan path: a warm summary line rides above the stat row, over the real counts', () => {
    const out = populated({ findings: 142, worthALook: 2, calibration: 'scan' });
    expect(out).toContain('Your store holds 142 detections — 2 worth your attention.');
    // A different set of real values flows straight through.
    const other = populated({ findings: 9, worthALook: 4, calibration: 'scan' });
    expect(other).toContain('Your store holds 9 detections — 4 worth your attention.');
  });

  it('floor path: no warm summary line — the floor path never scanned anything', () => {
    const out = populated({ calibration: 'floor' });
    expect(out).not.toContain('Your store holds');
    // The stat row still renders over the real store counts.
    expect(out).toContain('Health 72/100');
    expect(out).toContain('142 detections');
    expect(out).toContain('6 recommendations');
  });

  it('shows the posture line the user chose', () => {
    const out = populated();
    expect(out).toContain('Posture');
    expect(out).toContain('secret');
    expect(out).toContain('redact');
    // 'log' (ActionTaken) surfaces to the user as 'monitor'.
    expect(out).toContain('monitor');
  });

  it("renders the '2 worth a look' handoff with the real surfaced count and the Open dashboard / Not now framing", () => {
    const out = populated({ worthALook: 2 });
    expect(out).toContain('2 worth a look — want to see them in the browser?');
    expect(out).toContain('Open dashboard');
    expect(out).toContain('Not now');
    // The count is the surfaced value, echoed — a different count flows through.
    expect(populated({ worthALook: 5 })).toContain('5 worth a look');
  });

  it('the Try line names only skills the plugin actually registers, by their declared names', () => {
    const out = populated();
    const tryLine = out.split('\n').find((l) => l.includes('Try:'));
    expect(tryLine).toBeDefined();
    const named = tryLine?.match(/aka-[a-z]+/g) ?? [];
    // The line actually names skills (guards against an empty match passing).
    expect(named.length).toBeGreaterThan(0);
    for (const skill of named) {
      expect(REGISTERED.has(skill)).toBe(true);
    }
    // The not-yet-shipped rename targets do not exist yet — the Try line must not print them.
    expect(out).not.toContain('aka-secretscan');
    expect(out).not.toContain('aka-codescan');
  });

  it('builds the Try line through the registry mechanism — an unregistered curated skill throws', () => {
    // The Try line's curated set is validated against the registry, not
    // free-printed: a registry missing one of its curated skills fails loud
    // rather than rendering a call-to-action the user cannot invoke.
    const withoutDashboard = REGISTRY.filter((s) => s !== 'aka-dashboard');
    expect(() =>
      renderFirstRun(
        { calibration: 'floor', health: 72, findings: 0, recommendations: 0 },
        withoutDashboard,
      ),
    ).toThrow(/aka-dashboard/);
  });

  it('clean scan hides the Top findings section', () => {
    const out = populated({ topFindings: [], worthALook: 0 });
    expect(out).not.toContain('Top findings');
  });

  it('nothing surfaced — stats degrade to an honest empty-state, no fabricated count, card stays tidy', () => {
    // No scan surfaced anything: no worthALook, an empty store (0 findings /
    // recommendations), a clean scan (no top findings). The card degrades
    // honestly — the numeric stats triple becomes explicit empty-state copy
    // rather than a bare '0 detections · 0 recommendations' scan tally, and the
    // dashboard handoff is withheld (never a fabricated '0 worth a look').
    const out = renderFirstRun(
      {
        hooks: 'running',
        calibration: 'scan',
        posture: renderPosture([{ category: 'secret', action: 'redact' }]),
        health: 40,
        findings: 0,
        recommendations: 0,
        topFindings: [],
        // worthALook intentionally omitted — nothing surfaced.
      },
      REGISTRY,
    );

    // No fabricated dashboard handoff, no bare numeric scan tally, and no
    // fabricated warm-summary claim of a review over zero detections.
    expect(out).not.toContain('worth a look');
    expect(out).not.toContain('0 detections');
    expect(out).not.toContain('0 recommendations');
    expect(out).not.toContain('Your store holds');
    // Instead, an explicit honest empty-state line.
    expect(out).toContain("you're starting clean");
    // The card still reads as a tidy success state: scan-path heading + posture.
    expect(out).toContain("You're all set — tuned to this machine.");
    expect(out).toContain('Posture');
    expect(out).toContain('secret');
    expect(out).toContain('redact');
  });

  it('lists the top findings table when the scan caught something', () => {
    const out = populated({
      topFindings: [
        finding({ ruleId: 'secrets/aws-access-key', category: 'secret', severity: 'critical' }),
        finding({ ruleId: 'pii/email', category: 'pii', severity: 'low' }),
      ],
    });
    expect(out).toContain('Top findings (2)');
    expect(out).toContain('secrets/aws-access-key');
    expect(out).toContain('pii/email');
    // The masked match shows; the raw secret never does (finding() masks it).
    expect(out).toContain('AKIA…MPLE');
  });
});

describe('buildHandoffOffer — the structured handoff payload', () => {
  it('live-key branch — chain entry composed with the dashboard handoff', () => {
    // 5 surfaced important findings, 3 of them live-key secrets.
    const offer = buildHandoffOffer(5, 3);
    expect(SetupHandoffOffer.safeParse(offer).success).toBe(true);
    // Both counts are whatever the caller derived from the store — echoed, not invented.
    expect(offer.worthALook).toBe(5);
    expect(offer.liveKeys).toBe(3);
    // A surfaced live-key count composes the chain-entry option AHEAD of — never
    // in place of — the dashboard handoff.
    expect(offer.options).toEqual([
      { id: 'enter-remediation', label: 'Review leaked keys' },
      { id: 'open-dashboard', label: 'Open dashboard' },
      { id: 'not-now', label: 'Not now' },
    ]);
  });

  it('important-but-no-secrets — surfaced findings without live keys offer no remediation', () => {
    // 3 surfaced important findings, none of them live-key secrets: the gate is
    // the live-key count, NOT the all-category surfaced count, so no chain entry.
    const offer = buildHandoffOffer(3, 0);
    expect(SetupHandoffOffer.safeParse(offer).success).toBe(true);
    expect(offer.worthALook).toBe(3);
    // No live keys → no remediation offered, just the dashboard handoff.
    expect(offer.options).toEqual([
      { id: 'open-dashboard', label: 'Open dashboard' },
      { id: 'not-now', label: 'Not now' },
    ]);
  });

  it('honest zero — a clean store carries a real 0, plain dashboard handoff only', () => {
    const offer = buildHandoffOffer(0, 0);
    expect(SetupHandoffOffer.safeParse(offer).success).toBe(true);
    expect(offer.worthALook).toBe(0);
    // Nothing surfaced → no remediation offered, just the dashboard handoff.
    expect(offer.options).toEqual([
      { id: 'open-dashboard', label: 'Open dashboard' },
      { id: 'not-now', label: 'Not now' },
    ]);
  });
});

describe('topFindings', () => {
  it('ranks by severity then recency, capped to the limit', () => {
    const ranked = topFindings(
      [
        finding({ ruleId: 'low-old', severity: 'low', occurredAt: '2026-06-19T08:00:00.000Z' }),
        finding({ ruleId: 'crit', severity: 'critical', occurredAt: '2026-06-19T09:00:00.000Z' }),
        finding({ ruleId: 'high-old', severity: 'high', occurredAt: '2026-06-19T08:00:00.000Z' }),
        finding({ ruleId: 'high-new', severity: 'high', occurredAt: '2026-06-19T10:00:00.000Z' }),
      ],
      3,
    );
    expect(ranked.map((f) => f.ruleId)).toEqual(['crit', 'high-new', 'high-old']);
  });
});

// `renderDetections` is the plugin's read surface for the installed packs, and
// the policy column is the one thing on it that is DERIVED rather than echoed.
// It had no coverage at all, so the archetype name it prints could drift from
// the catalog — and from `aka detections` and the dashboard, which render the
// same assignment — without anything failing.
describe('renderDetections — the policy column', () => {
  const item = (overrides: Partial<DetectionListItem>): DetectionListItem => ({
    id: 'aka/secrets',
    name: 'Secrets',
    version: '2.0.0',
    enabled: true,
    origin: 'library',
    namespace: 'aka',
    packId: 'secrets',
    ruleCount: 21,
    ...overrides,
  });

  it('prints each built-in by its CATALOG NAME, not its id', () => {
    // Derived from the canonical set so a new archetype cannot reach this
    // surface spelled differently from every other one.
    for (const id of KNOWN_BUILTIN_IDS) {
      const out = renderDetections([item({ policyId: id })]);
      expect(out, `${id} is not rendered by its catalog name`).toContain(BUILTIN_POLICIES[id].name);
    }
  });

  it('renders an UNASSIGNED pack as the monitor-by-default posture', () => {
    // Every enforcement path coalesces an unassigned pack to Monitor; a surface
    // that showed it blank would read as "no policy" rather than "log only".
    const out = renderDetections([item({})]);
    expect(out).toContain(BUILTIN_POLICIES[DEFAULT_PACK_POLICY_ID].name);
  });

  it('prints a CUSTOM policy id verbatim rather than misreporting it', () => {
    // An id the catalog does not carry is not a built-in, and least of all
    // Monitor — which would read as log-only for a policy that may block.
    const out = renderDetections([item({ policyId: 'my-custom-policy' })]);
    expect(out).toContain('my-custom-policy');
    expect(out).not.toContain(BUILTIN_POLICIES[DEFAULT_PACK_POLICY_ID].name);
  });
});

describe('runQuery findings — web-capture drift', () => {
  // Every case here reads with consent in hand: it is resolved at the
  // plugin's I/O boundary (query.ts) from the same predicate the CLI and
  // the native host apply, and runQuery takes it as an option because this
  // module reads no files. The gate itself is the case at the end.
  const CONSENTED = { webCaptureConsent: true } as const;

  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'aka-query-'));
  });
  afterEach(() => {
    removeTree(dir);
  });

  const SECRET = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');

  function config(dataDir: string): PluginConfig {
    return {
      settings: {
        specVersion: 1,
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

  const BASE_STATUS: WebCaptureStatus = {
    patched: true,
    live: false,
    blind: false,
    sendsSeenDom: 0,
    exchangesSeenNet: 0,
    parseFailures: 0,
    unparsedBodies: 0,
    shapeMisses: [],
    conversationEndpoints: 0,
    closed: false,
    enforcement: 'watching',
  };

  const DRIFTING: WebCaptureStatus = {
    ...BASE_STATUS,
    conversationEndpoints: 1,
    closed: false,
    enforcement: 'watching',
    blind: true,
    sendsSeenDom: 3,
  };

  // Writes a capture_status row straight into the store on its own handle —
  // the same shape cli/test/commands/extension.test.ts's seedStatus uses.
  // The store itself is created/migrated lazily by the first open, exactly as
  // handleCapture below relies on.
  function seedCaptureStatus(tool: WebSourceTool, status: WebCaptureStatus): void {
    const db = openLocalDatabase(dir);
    try {
      db.auditEvents.insertAuditEvent({
        id: `${tool}-status-${randomUUID()}`,
        eventType: 'capture_status',
        // Stamped NOW, not at a fixed date: the store read is bounded to
        // the last CAPTURE_STATUS_RECENCY_MS, so a literal calendar date
        // ages out of the window as the wall clock passes it and every
        // case below would then pass because nothing was read at all.
        startedAt: new Date().toISOString(),
        attributes: toCaptureStatusAttributes(status, tool),
      });
    } finally {
      db.close();
    }
  }

  // The real gateway's methods live on its class prototype, so a bare
  // `{ ...gateway }` copies only its instance fields and drops every method —
  // this keeps the prototype (so recentFindings/healthSummary keep working)
  // and shadows just readCaptureStatuses with one that rejects.
  function withFailingCaptureRead(
    gateway: Awaited<ReturnType<typeof resolveDataGateway>>,
  ): typeof gateway {
    return Object.assign(Object.create(Object.getPrototypeOf(gateway) as object), gateway, {
      readCaptureStatuses: () => Promise.reject(new Error('boom')),
    }) as typeof gateway;
  }

  it('is quiet on an empty store — no capture_status row at all', async () => {
    // A real finding too, so the case is not vacuous on an empty screen.
    await handleCapture(
      { kind: 'prompt', sourceTool: 'antigravity', text: `here is a key ${SECRET}` },
      config(dir),
    );

    const gateway = resolveDataGateway(config(dir));
    try {
      const out = await runQuery('findings', gateway, CONSENTED);
      expect(out).toContain('Recent findings');
      expect(out).not.toContain('web-capture-drift');
      expect(out).not.toContain('Web chat capture');
    } finally {
      await gateway.close();
    }
  });

  it("is quiet on today's state — a build declaring no endpoints", async () => {
    seedCaptureStatus('chatgpt', {
      ...BASE_STATUS,
      conversationEndpoints: 0,
      closed: false,
      patched: true,
      blind: true,
      parseFailures: 7,
      shapeMisses: ['a', 'b'],
      sendsSeenDom: 9,
    });

    const gateway = resolveDataGateway(config(dir));
    try {
      const out = await runQuery('findings', gateway, CONSENTED);
      expect(out).not.toContain('web-capture-drift');
      expect(out).not.toContain('Web chat capture');
    } finally {
      await gateway.close();
    }
  });

  it('fires on drift, naming the site, state, rule, severity and remediation', async () => {
    seedCaptureStatus('claude-ai', {
      ...BASE_STATUS,
      conversationEndpoints: 1,
      closed: false,
      blind: true,
      sendsSeenDom: 3,
    });

    const gateway = resolveDataGateway(config(dir));
    try {
      const out = await runQuery('findings', gateway, CONSENTED);
      expect(out).toContain('Web chat capture');
      expect(out).toContain('claude-ai');
      expect(out).toContain('blind');
      expect(out).toContain('web-capture-drift');
      expect(out).toContain('medium');
      expect(out).toContain('the network capture never saw');
      expect(out).toContain('reload the tab');
    } finally {
      await gateway.close();
    }
  });

  it('fires on drift even with an empty findings table', async () => {
    seedCaptureStatus('claude-ai', {
      ...BASE_STATUS,
      conversationEndpoints: 1,
      closed: false,
      blind: true,
      sendsSeenDom: 3,
    });

    const gateway = resolveDataGateway(config(dir));
    try {
      const out = await runQuery('findings', gateway, CONSENTED);
      expect(out).toContain('No findings recorded yet');
      expect(out).toContain('Web chat capture');
    } finally {
      await gateway.close();
    }
  });

  it('the severity filter gates the block', async () => {
    seedCaptureStatus('claude-ai', {
      ...BASE_STATUS,
      conversationEndpoints: 1,
      closed: false,
      blind: true,
      sendsSeenDom: 3,
    });

    const gateway = resolveDataGateway(config(dir));
    try {
      const low = await runQuery('findings', gateway, { severity: 'low', ...CONSENTED });
      expect(low).not.toContain('Web chat capture');

      const medium = await runQuery('findings', gateway, { severity: 'medium', ...CONSENTED });
      expect(medium).toContain('Web chat capture');
    } finally {
      await gateway.close();
    }
  });

  it('a failing capture-status read costs the block and nothing else', async () => {
    seedCaptureStatus('claude-ai', {
      ...BASE_STATUS,
      conversationEndpoints: 1,
      closed: false,
      blind: true,
      sendsSeenDom: 3,
    });
    await handleCapture(
      { kind: 'prompt', sourceTool: 'antigravity', text: `here is a key ${SECRET}` },
      config(dir),
    );

    const gateway = resolveDataGateway(config(dir));
    try {
      const faulty = withFailingCaptureRead(gateway);
      const out = await runQuery('findings', faulty, CONSENTED);
      expect(out).toContain('Recent findings');
      expect(out).not.toContain('Web chat capture');
    } finally {
      await gateway.close();
    }
  });

  it('says nothing when web-chat capture consent is not valid', async () => {
    // The block is gated on consent ahead of the store read, so a machine
    // whose capture has been switched off — or whose grant a consent-version
    // bump retired — stops reciting the last verdict it happened to store.
    // Nothing can supersede that verdict once the native host stops
    // recording, so printing it would tell the user to reload a tab nothing
    // is watching.
    seedCaptureStatus('claude-ai', DRIFTING);

    const gateway = resolveDataGateway(config(dir));
    try {
      // Omitted entirely, then said explicitly: an option a caller forgets
      // must land on the same side as one it declines.
      expect(await runQuery('findings', gateway)).not.toContain('Web chat capture');
      expect(await runQuery('findings', gateway, { webCaptureConsent: false })).not.toContain(
        'Web chat capture',
      );

      // The control: the identical store and gateway, read WITH consent,
      // does print the block — so the two absences are the gate's doing.
      expect(await runQuery('findings', gateway, CONSENTED)).toContain('Web chat capture');
    } finally {
      await gateway.close();
    }
  });
});

describe('read-surface footers name skills this host can actually invoke', () => {
  // This host invokes a skill by its frontmatter `name:` (`aka-health`), not as a
  // slash command — `/aka:health` is the Claude Code plugin's namespace and
  // resolves to nothing here. Neither footer was pinned by anything, which is
  // exactly how the sibling plugin's two footers drifted to a bare `/recommend`.
  const REGISTRY = readRegisteredSkills();

  const summary: HealthSummary = {
    findings: 2,
    byAction: { block: 1, redact: 1, warn: 0, allow: 0, log: 0 },
    bySeverity: { critical: 1, high: 0, medium: 0, low: 1 },
    coverage: 1,
  };
  const status = {
    score: 72,
    unreviewed: { critical: 1, high: 0, medium: 0, low: 1 },
    openFindings: 2,
  };

  it('the health footer names the recommend skill', () => {
    const findings = [finding(), finding({ category: 'pii', severity: 'low' })];
    const out = renderHealth(buildHealthReport(summary, findings, []), 'running');
    expect(out).toContain('Use the aka-recommend skill to review');
    // No slash-command form of any kind reaches this host's transcript.
    expect(out).not.toContain('/aka:');
    expect(out).not.toContain('/recommend');
  });

  it('the recommend footer names the recommend and health skills', () => {
    const findings = [finding(), finding({ category: 'pii', severity: 'low' })];
    const recs = buildRecommendations(findings);
    // The footer renders only on the populated path, so an empty build would
    // leave every assertion below holding vacuously.
    expect(recs.length).toBeGreaterThan(0);
    const out = renderRecommend(recs, status, 'running');
    expect(out).toContain('Use aka-recommend <n> to act on one, or aka-health for the summary.');
    expect(out).not.toContain('/aka:');
    expect(out).not.toContain('/health');
  });

  it('every skill either footer names is one the plugin ships', () => {
    // The names are read OUT OF the rendered footers rather than listed here, so
    // a footer that grows a third skill is checked too. Listing them instead
    // would pass while that third skill was renamed out of existence.
    const findings = [finding(), finding({ category: 'pii', severity: 'low' })];
    const health = renderHealth(buildHealthReport(summary, findings, []), 'running');
    const recommend = renderRecommend(buildRecommendations(findings), status, 'running');
    const named = [
      ...health.matchAll(/\baka-[a-z-]+/g),
      ...recommend.matchAll(/\baka-[a-z-]+/g),
    ].map((m) => m[0]);
    expect(named.length).toBeGreaterThan(0);
    for (const skill of named) expect(REGISTRY).toContain(skill);
  });
});

// With findings in the store these screens are full, and the notice must not be
// left to the empty ones.
const LOG = '~/.gemini/antigravity-cli/log/';
describe.each([
  { hooks: 'missing', footer: 'PreToolUse hook left no mark' },
  { hooks: 'unknown', footer: 'PreToolUse hook not checked' },
] as const)('screens with content while the hooks are $hooks', ({ hooks, footer }) => {
  const status = {
    score: 100,
    unreviewed: { critical: 0, high: 0, medium: 0, low: 1 },
    openFindings: 1,
  };

  it.each([
    ['findings', () => renderFindings([finding()], status, undefined, hooks)],
    ['recommend', () => renderRecommend(buildRecommendations([finding()]), status, hooks)],
  ])('%s says where to look and gives no score', (_name, render) => {
    const out = render();
    expect(out).toContain(LOG);
    expect(out).toContain(footer);
    expect(out).not.toContain('/100');
  });

  it('the setup summary says where to look, gives no score and does not say all set', () => {
    const out = renderFirstRun(
      {
        calibration: 'scan',
        health: 100,
        findings: 3,
        recommendations: 1,
        worthALook: 1,
        topFindings: [finding()],
        hooks,
      },
      readRegisteredSkills(),
    );
    expect(out).toContain(LOG);
    expect(out).toContain('3 detections');
    expect(out).not.toContain('/100');
    expect(out).not.toContain("You're all set");
  });

  it('the setup summary does not call an empty store clean', () => {
    const out = renderFirstRun(
      { calibration: 'floor', health: 100, findings: 0, recommendations: 0, hooks },
      readRegisteredSkills(),
    );
    expect(out).toContain(LOG);
    expect(out).toContain('No findings recorded yet.');
    expect(out).not.toContain('Nothing needs your attention');
    expect(out).not.toContain('starting clean');
  });
});

it.each(['running', 'missing', 'unknown'] as const)(
  'an empty findings screen names the level it was filtered to, hooks %s',
  (hooks) => {
    const status = {
      score: 72,
      unreviewed: { critical: 1, high: 0, medium: 0, low: 0 },
      openFindings: 1,
    };
    const out = renderFindings([], status, 'low', hooks);
    expect(out).toContain('No low findings recorded yet');
    expect(out.includes(LOG)).toBe(hooks !== 'running');
    expect(out).not.toContain('/100');
  },
);

describe('renderFindings — variable name', () => {
  it('shows the variable a secret was assigned to beside its masked match', () => {
    const ansi = new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*m`, 'g');
    const status = {
      score: 72,
      unreviewed: { critical: 1, high: 0, medium: 0, low: 0 },
      openFindings: 1,
    };
    const name = ['STRIPE', 'SECRET', 'KEY'].join('_');
    const out = renderFindings([finding({ variableName: name })], status).replace(ansi, '');
    expect(out).toContain(`${name} = AKIA…MPLE`);
  });
});

describe('renderStatusLine', () => {
  const summary: HealthSummary = {
    findings: 0,
    byAction: { block: 0, redact: 0, warn: 0, allow: 0, log: 0 },
    bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
    coverage: 1,
  };

  it('prints the score when the hook runs', () => {
    expect(visible(renderStatusLine(summary, 'running'))).toMatch(/health \d+\/100/);
  });

  it.each([
    ['missing', 'PreToolUse hook left no mark'],
    ['unknown', 'PreToolUse hook not checked'],
  ] as const)('gives no score while the hook is %s', (hooks, words) => {
    const out = visible(renderStatusLine(summary, hooks));
    expect(out).toContain(words);
    expect(out).not.toContain('/100');
  });
});

it('the first-run card gives no score when it is told nothing about the hook', () => {
  const out = renderFirstRun(
    { calibration: 'floor', health: 100, findings: 0, recommendations: 0 },
    readRegisteredSkills(),
  );
  expect(out).toContain('Could not check whether Antigravity runs');
  expect(out).not.toContain("You're all set");
});

// The status line is coloured; the words are what is asserted.
function visible(text: string): string {
  // eslint-disable-next-line no-control-regex -- matching the ANSI CSI escape
  return text.replace(/\x1b\[[0-9;]*m/g, '');
}

// The card cannot see whether a settings write succeeded.
it.each(['missing', 'unknown'] as const)(
  'the first-run card does not say the settings were saved while the hook is %s',
  (hooks) => {
    const out = renderFirstRun(
      { calibration: 'floor', health: 100, findings: 0, recommendations: 0, hooks },
      readRegisteredSkills(),
    );
    expect(out).not.toContain('settings are saved');
    expect(out.startsWith('! ')).toBe(true);
  },
);

describe('a screen told nothing about the hook', () => {
  const status = {
    score: 72,
    unreviewed: { critical: 0, high: 0, medium: 0, low: 1 },
    openFindings: 1,
  };
  const summary: HealthSummary = {
    findings: 1,
    byAction: { block: 0, redact: 0, warn: 0, allow: 0, log: 1 },
    bySeverity: { critical: 0, high: 0, medium: 0, low: 1 },
    coverage: 1,
  };

  it.each([
    ['findings', () => renderFindings([finding()], status)],
    ['empty findings', () => renderFindings([], status)],
    ['recommend', () => renderRecommend(buildRecommendations([finding()]), status)],
    ['health', () => renderHealth(buildHealthReport(summary, [finding()], []))],
  ])('%s gives no score', (_name, render) => {
    const out = render();
    expect(out).toContain('PreToolUse hook');
    expect(out).not.toContain('/100');
  });
});
