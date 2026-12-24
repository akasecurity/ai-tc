/**
 * The isolated scan's worker has to be reachable from the PUBLISHED plugin, and
 * that is the one thing source-level tests cannot show.
 *
 * The plugin ships `scripts/` and nothing else — no `src/`, no `node_modules`.
 * A worker URL resolved against a source path therefore points at a file that
 * was never packaged, and the trap is that it works perfectly in the repo and
 * under vitest: every local test passes and only an installed plugin fails, by
 * silently losing the bound it was installed for. So this suite drives the real
 * built artifacts — the worker from a directory with nothing else in it, and a
 * real hook whose own inlined resolver has to find it.
 *
 * Ported from plugins/claude-code's copy. The shape of the check is identical;
 * what differs is this host's hook surface — there is no UserPromptSubmit here,
 * so the end-to-end leg drives `pre-tool-use.js` with Antigravity's camelCase
 * `toolCall` payload, and asserts this host's explicit fail-open literal.
 */
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';

import { openLocalDatabase } from '@akasecurity/persistence';
import { bundledDetections, ruleProbeKey } from '@akasecurity/plugin-sdk';
import { Rule } from '@akasecurity/schema';
import { afterAll, describe, expect, it } from 'vitest';

import { removeTrees } from '../../../../test/helpers/remove-tree.ts';

// test/e2e -> plugins/antigravity
const PLUGIN_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCRIPTS_DIR = join(PLUGIN_ROOT, 'scripts');

// The filename the SDK's resolver probes for (packages/plugin-sdk/src/
// isolated-scan.ts). tsup's entry key is what produces it, so the two have to
// be changed together or the worker becomes unreachable at runtime.
const WORKER_SCRIPT = 'scan-worker.js';
const SOURCE_WORKER_REFERENCE = /['"`]\.\/scan-worker\.ts['"`]/;

// A string only `guarded-scan.ts` emits, and it is reachable only through
// `createPluginRuntime`. Any emitted script carrying it therefore builds a
// runtime, scans, and needs the worker beside it — which is what makes this a
// derived list rather than one somebody has to remember to extend when a new
// runtime-bearing hook is added.
const RUNTIME_MARKER = 'isolated scanning is off for ';

// The scripts that must be in the derived set. Not a substitute for deriving
// it: this is the check that the marker itself has not been renamed away, which
// would otherwise empty the set and make every assertion below vacuous.
//
// This host's set is smaller than Claude Code's, and the absences are the
// documented limits rather than an oversight — so they are worth reading as
// part of the assertion:
//   - no `user-prompt-submit.js`: there is no such event here.
//   - no `pre-invocation.js`: that event carries NO prompt text, so the
//     once-per-conversation pass it hosts has nothing to scan.
//   - no `post-tool-use.js`: that event receives NO tool result, so there is no
//     live response scanning on this host at all.
// If any of those three ever starts building a runtime, this list is what makes
// someone notice that the host contract changed.
const KNOWN_RUNTIME_SCRIPTS = ['pre-tool-use.js', 'filescan.js', 'backfill.js', 'remediate.js'];

// The pulled pack the hook case installs. Its pattern is not among the bundled
// rules, so the runtime treats it as unverified — which is the ONLY condition
// under which a worker is started at all.
const PULLED_PACK_RULE = Rule.parse({
  specVersion: 1,
  id: 'e2e-worker/marker',
  name: 'Isolated-scan e2e marker',
  category: 'secret',
  severity: 'high',
  matcher: { type: 'regex', pattern: 'ZQXJ[0-9]{8}', flags: 'g' },
  examples: ['ZQXJ12345678'],
});
const PULLED_MATCH = 'ZQXJ12345678';

const temps: string[] = [];

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  temps.push(dir);
  return dir;
}

function runtimeBearingScripts(): string[] {
  return readdirSync(SCRIPTS_DIR).filter(
    (name) =>
      name.endsWith('.js') &&
      readFileSync(join(SCRIPTS_DIR, name), 'utf8').includes(RUNTIME_MARKER),
  );
}

afterAll(() => {
  removeTrees(temps);
});

describe('the built scan worker', () => {
  it('is emitted beside every hook that builds a runtime', () => {
    expect(existsSync(join(SCRIPTS_DIR, WORKER_SCRIPT))).toBe(true);

    const derived = runtimeBearingScripts();
    // If the marker string is ever reworded, this is what fails — rather than
    // the set quietly becoming empty and every check below passing on nothing.
    expect(derived).toEqual(expect.arrayContaining(KNOWN_RUNTIME_SCRIPTS));

    for (const script of derived) {
      const bundle = readFileSync(join(SCRIPTS_DIR, script), 'utf8');
      // The inlined resolver looks for exactly this name next to itself. If the
      // tsup entry is renamed or dropped, every isolated scan degrades to the
      // built-in packs only — quietly, and only once installed.
      expect(bundle).toContain(WORKER_SCRIPT);
      // The source-run fallback is derived from the built URL at runtime, so no
      // hook carries the source worker's path as a string. Matched quoted: the
      // worker's own non-minified bundle names its source file in an unquoted
      // module-origin comment, which is not a reference to load it.
      expect(bundle).not.toMatch(SOURCE_WORKER_REFERENCE);
    }
  });

  it('runs and scans with no node_modules anywhere above it', async () => {
    // A temp dir has no node_modules anywhere above it, which is the property
    // that makes this a test of self-containment rather than of the repo.
    const dir = tempDir('aka-scan-worker-');
    cpSync(SCRIPTS_DIR, join(dir, 'scripts'), { recursive: true });

    const worker = new Worker(join(dir, 'scripts', WORKER_SCRIPT), {
      workerData: {
        verified: [],
        unverified: [
          {
            specVersion: 1,
            id: 'pulled/aws-key',
            name: 'AWS key',
            category: 'secret',
            severity: 'high',
            matcher: { type: 'regex', pattern: 'AKIA[A-Z0-9]{16}', flags: 'g' },
          },
        ],
      },
    });

    try {
      const findings = await new Promise<{ ruleId: string; rawMatch: string }[]>(
        (resolve, reject) => {
          worker.on('error', reject);
          worker.on('exit', () => {
            reject(new Error('the worker exited before answering'));
          });
          worker.on('message', (message: { kind: string; findings?: never[] }) => {
            // The worker announces itself before it will take work; the parent
            // pool starts its deadline off exactly this message.
            if (message.kind === 'ready') {
              worker.postMessage({
                kind: 'scan',
                id: 1,
                text: 'deploy with AKIA0123456789ABCDEF now',
                attribute: false,
              });
            }
            if (message.kind === 'result') resolve(message.findings ?? []);
            if (message.kind === 'failed') reject(new Error('the worker reported a scan failure'));
          });
        },
      );

      expect(findings.map((f) => f.ruleId)).toEqual(['pulled/aws-key']);
      expect(findings[0]?.rawMatch).toBe('AKIA0123456789ABCDEF');
    } finally {
      await worker.terminate();
    }
  });

  it('is found by a real hook’s own resolver, from the built scripts', async () => {
    // The assertions above prove the file is emitted and that it runs. Neither
    // drives `resolveWorkerUrl()` as the SHIPPED bundle inlines it — and that
    // is the half that fails only once installed. So this runs a built hook
    // end to end against a throwaway home with a pulled regex rule installed,
    // which is the one condition that starts a worker at all.
    const home = tempDir('aka-worker-home-');
    const dataDir = join(home, '.aka', 'data');
    mkdirSync(dataDir, { recursive: true });

    const db = openLocalDatabase(dataDir);
    try {
      db.installedPacks.recordInventory([
        ...bundledDetections(),
        {
          namespace: 'e2e-worker',
          packId: 'marker',
          version: '1.0.0',
          name: 'Isolated-scan e2e pack',
          rules: [PULLED_PACK_RULE],
        },
      ]);
    } finally {
      db.close();
    }

    const result = spawnSync(process.execPath, [join(SCRIPTS_DIR, 'pre-tool-use.js')], {
      input: JSON.stringify({
        toolCall: { name: 'run_command', args: { CommandLine: `echo ${PULLED_MATCH}` } },
        stepIdx: 0,
        conversationId: 'e2e-worker-conversation',
        workspacePaths: [home],
      }),
      encoding: 'utf8',
      // The scripts resolve ~/.aka through os.homedir(), which reads HOME on
      // POSIX and USERPROFILE on Windows. Keep both pointed at the throwaway.
      env: { ...processEnv(), HOME: home, USERPROFILE: home },
      maxBuffer: 64 * 1024 * 1024,
    });

    // Fail-open first, and on THIS host that means an explicit allow literal:
    // the adapter always prints its answer, so that it does not depend on how a
    // version of the host reads silence. Asserting the literal (not the absence of
    // a deny) is what keeps this from passing on empty stdout.
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('"decision"');

    // The positive control. Without it the stderr assertion below is vacuous —
    // a hook that never isolated anything also never warns about losing its
    // worker. A finding from the PULLED rule can only exist if the worker was
    // resolved, started, and answered.
    const after = openLocalDatabase(dataDir);
    try {
      // Positive control, part one: the rule was measured. Only a rule the
      // runtime treats as UNVERIFIED reaches the timing gate, and the gate runs
      // in a worker of its own — so this row cannot exist unless the resolver
      // found the script from inside the built hook.
      const key = ruleProbeKey(PULLED_PACK_RULE);
      expect(key).toBeDefined();
      expect(after.ruleProbeCache.getVerdict(key ?? '')?.verdict).toBe('safe');

      // Part two: being unverified, it runs ONLY in the scan worker. A hook
      // that lost its worker drops these rules and keeps the built-in packs, so
      // a finding from this rule is proof the isolated scan answered.
      const recent = await after.findings.recentFindings({ limit: 50 });
      expect(recent.map((f) => f.ruleId)).toContain('e2e-worker/marker');
    } finally {
      after.close();
    }
    // And the resolver never fell back. This is the line the shipped plugin
    // would print, once, on every machine, if the worker URL pointed at a
    // source path that was never packaged.
    expect(result.stderr).not.toContain('the scan worker script was not found');
  });
});

// The host env, read once so the child spawn inherits PATH/node while pointing
// the home dir at a throwaway. Overriding the home is the only way to redirect
// ~/.aka — the scripts must not (and do not) hard-resolve it.
function processEnv(): NodeJS.ProcessEnv {
  // eslint-disable-next-line n/no-process-env -- an e2e spawn of the real scripts needs the host PATH
  return process.env;
}
