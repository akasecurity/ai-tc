/**
 * When the call's scan budget is spent before the extracted payloads are
 * scanned, the command is scanned again with every rule on rather than allowed
 * on the strength of a payload scan that never ran.
 */
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { openLocalDatabase } from '@akasecurity/persistence';
import type { CaptureResult, PluginRuntime } from '@akasecurity/plugin-sdk';
import { bundledDetections, shippedRegexMatchers } from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { runPreToolUse } from '../../src/hooks/pre-tool-use-run.ts';
import type { ScanDeadline } from '../../src/hooks/scan-response.ts';
import type { HookOutput } from '../../src/hooks/shared.ts';

const refusePayloads = vi.hoisted(() => ({ value: false }));
const captured = vi.hoisted(() => ({ kinds: [] as string[] }));

// The runtime is the real one; a code_change capture (an extracted payload) is
// answered as a scan that did not finish when the test asks for it.
vi.mock('@akasecurity/plugin-sdk', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  const real = actual.createPluginRuntime as (...args: unknown[]) => PluginRuntime;
  return {
    ...actual,
    createPluginRuntime: (...args: unknown[]): PluginRuntime => {
      const runtime = real(...args);
      return {
        ...runtime,
        capture: (input, opts) => {
          captured.kinds.push(input.kind);
          return refusePayloads.value && input.kind === 'code_change'
            ? Promise.resolve({
                action: 'block',
                text: null,
                findings: [],
                scanIncomplete: 'timeout',
              } satisfies CaptureResult)
            : runtime.capture(input, opts);
        },
      };
    },
  };
});

// A call deadline already passed on its own clock, whatever performance.now() says.
const spentDeadline: ScanDeadline = { at: 1_000, now: () => 1_001 };

const pack = bundledDetections().find((p) =>
  p.rules.some((r) => r.id === 'code-flaws/deser-pickle'),
);

describe('a Bash command whose payload scan runs out of budget', () => {
  let home: string;

  beforeEach(() => {
    home = mkdtempSync(join(tmpdir(), 'aka-bash-budget-'));
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
    const db = openLocalDatabase(join(home, '.aka', 'data'), {
      shippedRegexMatchers: shippedRegexMatchers(),
    });
    try {
      db.installedPacks.recordInventory(bundledDetections());
      if (pack) db.installedPacks.setPolicy(pack.namespace, pack.packId, 'block');
    } finally {
      db.close();
    }
  });

  afterEach(() => {
    refusePayloads.value = false;
    captured.kinds.length = 0;
    vi.unstubAllEnvs();
    removeTree(home);
  });

  async function denied(command: string, scanDeadline?: ScanDeadline): Promise<boolean> {
    const out: HookOutput[] = [];
    await runPreToolUse(
      { tool_name: 'Bash', tool_input: { command }, session_id: 'budget-test', cwd: home },
      (output) => {
        out.push(output);
        return Promise.resolve();
      },
      { mode: 'hook', ...(scanDeadline === undefined ? {} : { scanDeadline }) },
    );
    return out.some(
      (o) =>
        'hookSpecificOutput' in o &&
        (o.hookSpecificOutput as { permissionDecision?: string }).permissionDecision === 'deny',
    );
  }

  const command = "cat > notes.py <<'EOF'\nobj = pickle.loads(blob)\nEOF\n";
  // Clean on the command line, so only the refusal can deny it.
  const clean = "cat > notes.txt <<'EOF'\nx = 1\nEOF\n";

  it('refuses the call when the payload scan itself comes back incomplete', async () => {
    expect(await denied(clean)).toBe(false);
    refusePayloads.value = true;
    expect(await denied(clean)).toBe(true);
  });

  it('does not scan the command fields at all once a payload scan did not finish', async () => {
    refusePayloads.value = true;
    // A command that would deny on its own: the refusal skips its scan, and the
    // call is denied for the payload alone.
    expect(await denied(command)).toBe(true);
    expect(captured.kinds).toEqual(['code_change']);
  });

  it('scans the command with every rule on, and records its findings once, when the payloads were not scanned', async () => {
    expect(await denied(command, spentDeadline)).toBe(true);
    // The payload went unscanned, so the deny comes from the command fallback.
    expect(captured.kinds).not.toContain('code_change');
    const db = openLocalDatabase(join(home, '.aka', 'data'), {
      shippedRegexMatchers: shippedRegexMatchers(),
    });
    try {
      const recent = await db.findings.recentFindings({ limit: 50 });
      expect(recent.filter((f) => f.ruleId === 'code-flaws/deser-pickle')).toHaveLength(1);
    } finally {
      db.close();
    }
  });

  it('stops scanning payloads on the call deadline the large-input bound uses, not on a second clock', async () => {
    // The process clock is barely past the call's start, so only the deadline
    // passed in can say the budget is spent.
    expect(await denied(clean, spentDeadline)).toBe(false);
    expect(captured.kinds).not.toContain('code_change');
  });

  it('control: with budget left the .py payload is scanned and its finding recorded once', async () => {
    expect(await denied(command)).toBe(true);
    expect(captured.kinds).toContain('code_change');
    const db = openLocalDatabase(join(home, '.aka', 'data'), {
      shippedRegexMatchers: shippedRegexMatchers(),
    });
    try {
      const recent = await db.findings.recentFindings({ limit: 50 });
      expect(recent.filter((f) => f.ruleId === 'code-flaws/deser-pickle')).toHaveLength(1);
    } finally {
      db.close();
    }
  });

  it('with no deadline passed, scans the payloads in a process that has been up past the scan deadline', async () => {
    // The process clock reads a minute of uptime and keeps running in real time,
    // so the default deadline must be measured from this call, not from 0.
    const realNow = performance.now.bind(performance);
    const start = realNow();
    vi.spyOn(performance, 'now').mockImplementation(() => 60_000 + (realNow() - start));
    try {
      expect(await denied(clean)).toBe(false);
      expect(captured.kinds).toContain('code_change');
    } finally {
      vi.restoreAllMocks();
    }
  });
});
