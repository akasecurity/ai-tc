import { copyFileSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';

import { defineConfig } from 'tsup';

import { pathGateScript } from './src/hooks/credential-name-hints.ts';
import { hookClientScript } from './src/hooks/hook-server/client-script.ts';

// esbuild (on releases predating node:sqlite in its builtin list) externalizes
// the import but strips the `node:` prefix, emitting a bare `sqlite` specifier —
// a nonexistent npm package that crashes the hook at load. esbuild's own printer
// re-applies that stripping even when an onResolve plugin pins the path, so we
// restore the prefix on the emitted bundles instead.
//
// Hardened against the two ways a naive string-replace is fragile:
//   - matches only real module-specifier positions (`… from "sqlite"`,
//     `import("sqlite")`, `require("sqlite")`), so an incidental "sqlite" string
//     in a bundled dependency is left untouched; both quote styles are handled.
//   - re-scans each file afterward and throws if a bare specifier survives, so a
//     future change to esbuild's emit fails the BUILD loudly rather than shipping
//     a bundle that dies at load. A future esbuild that keeps `node:sqlite` on its
//     own yields zero rewrites and zero leftovers — no false failure.
const SPECIFIER_SOURCE = String.raw`(\bfrom\s*|\b(?:import|require)\(\s*)(['"])sqlite\2`;

function normalizeSqliteSpecifier(outDir: string): void {
  for (const name of readdirSync(outDir)) {
    if (!name.endsWith('.js')) continue;
    const file = join(outDir, name);
    const before = readFileSync(file, 'utf8');
    const after = before.replace(
      new RegExp(SPECIFIER_SOURCE, 'g'),
      (_match, prefix: string, quote: string) => `${prefix}${quote}node:sqlite${quote}`,
    );
    if (after !== before) writeFileSync(file, after);

    if (new RegExp(SPECIFIER_SOURCE).test(after)) {
      throw new Error(
        `tsup: ${name} still imports a bare "sqlite" specifier after node:sqlite ` +
          `normalization — esbuild's emit format may have changed. The hook would ` +
          `crash at load; failing the build instead.`,
      );
    }
  }
}

// The scripts hooks.json runs, by name. Each one is built twice: `<name>.js` is
// the launcher (src/hooks/launch.ts), which turns on Node's compile cache and
// then loads `<name>.body.js`, the hook itself. The launcher has to come first
// because an ES module is compiled before any of its code runs, so a hook
// cannot enable the cache for its own bundle.
const HOOK_ENTRIES: Record<string, string> = {
  'session-start': 'src/hooks/session-start.ts',
  'user-prompt-submit': 'src/hooks/user-prompt-submit.ts',
  'pre-tool-use': 'src/hooks/pre-tool-use.ts',
  'post-tool-use': 'src/hooks/post-tool-use.ts',
  // Prohibited-model governance. pre-model-switch is refusable (it is the only
  // point a model choice can be denied before it takes effect);
  // post-model-switch only records, and exists for the switches the harness
  // makes on its own, which pre-model-switch never sees.
  'pre-model-switch': 'src/hooks/pre-model-switch.ts',
  'post-model-switch': 'src/hooks/post-model-switch.ts',
  // Display-side pointer rendering: rewrites assistant-text deltas on screen
  // only (the transcript and the model keep the original)
  'message-display': 'src/hooks/message-display.ts',
  stop: 'src/hooks/stop.ts',
};

const PLUGIN_VERSION = (JSON.parse(readFileSync('package.json', 'utf8')) as { version: string })
  .version;

export default defineConfig({
  // Named entries keep the output flat in scripts/ — hooks.json paths depend on it
  entry: {
    ...Object.fromEntries(
      Object.entries(HOOK_ENTRIES).flatMap(([name, source]) => [
        [name, 'src/hooks/launch.ts'],
        [`${name}.body`, source],
      ]),
    ),
    // The long-lived process the hook client script (hook-client.sh) talks to.
    // Not a launcher pair: it is started once and then serves many calls.
    'hook-server': 'src/hook-server.ts',
    // The prompt.submit mod's helper (hooks/mod.ts runs it with $.process.run):
    // the one place a vault pointer is minted for a mod-rewritten prompt, so the
    // key stays out of the mod. Lands flat in scripts/ beside the hook scripts.
    'mod-tokenize': 'src/mod/tokenize-entry.ts',
    // The ui.render mod's helper: resolves vault pointers to what the screen
    // shows, so the vault stays out of the mod.
    'mod-reveal': 'src/mod/reveal-entry.ts',
    // The tool.call mod's helper: the vault and the store, for a tool call.
    'mod-tool-call': 'src/mod/tool-call-entry.ts',
    // The isolated scan's worker thread. hooks.json never names it — the plugin
    // SDK starts it by path from whichever hook is running, and every hook
    // script lands in this same directory. See src/scan-worker.ts.
    'scan-worker': 'src/scan-worker.ts',
    // The thread a policy script runs in. The runtime starts it by path, like the scan worker.
    'script-worker': '../../packages/sandbox/src/worker.ts',
    // Detached token-usage reconcile worker, spawned by the Stop hook (off the hot path)
    reconcile: 'src/reconcile.ts',
    // The detached policy-sync child, spawned by SessionStart when a machine is
    // attached. Lands flat in scripts/ like every other entry, because that is
    // where triggerPolicySync resolves it from.
    sync: 'src/sync.ts',
    // The detached history-drain child, spawned by SessionStart when a machine
    // is attached and its user granted sending pre-attach activity. Lands flat
    // in scripts/ like every other entry, because that is where
    // triggerHistorySync resolves it from.
    'history-sync': 'src/history-sync.ts',
    'content-retention': 'src/content-retention.ts',
    statusline: 'src/statusline.ts',
    // Read surface (/health · /findings · /recommend · /audit) + onboarding (/aka:setup)
    query: 'src/query.ts',
    // /aka:dashboard — launches the web dashboard via the `aka` CLI
    dashboard: 'src/dashboard.ts',
    onboard: 'src/onboard.ts',
    // /aka:setup FP-writeback adapter (reads a backfill --triage stream)
    'apply-suppressions': 'src/apply-suppressions.ts',
    intro: 'src/intro.ts',
    // /aka:setup start-light card (Not-now branch)
    'start-light': 'src/start-light.ts',
    firstrun: 'src/firstrun.ts',
    backfill: 'src/backfill.ts',
    filescan: 'src/filescan.ts',
    // /aka:setup frame-0.6 "Review leaked keys" — the secret-leak remediation
    // chain's production entry
    remediate: 'src/remediation/entry.ts',
  },
  format: ['esm'],
  platform: 'node',
  target: 'node24',
  outDir: 'scripts',
  splitting: false,
  // Hook scripts must be self-contained: the user's machine has no node_modules
  noExternal: [/^@akasecurity\//, 'zod', 'quickjs-emscripten-core', /^@jitl\/quickjs-/],
  onSuccess: async () => {
    normalizeSqliteSpecifier('scripts');
    // The interpreter's WebAssembly file, which script-worker.js reads from beside itself.
    copyFileSync(
      createRequire(new URL('../../packages/sandbox/package.json', import.meta.url)).resolve(
        '@jitl/quickjs-wasmfile-release-sync/wasm',
      ),
      join('scripts', 'quickjs.wasm'),
    );
    // Ship the locked triage rubric next to apply-suppressions.js. runJudge's
    // default path is not in the package `files`, so the adapter reads
    // scripts/triage-rubric.md at runtime — copied here from the single source,
    // the harness-agnostic rubric owned by @akasecurity/setup-wizard (each
    // harness plugin's build copies the same asset).
    copyFileSync(
      '../../packages/setup-wizard/assets/triage-rubric.md',
      join('scripts', 'triage-rubric.md'),
    );
    // Mark the emitted scripts as ESM. The plugin ships to the Claude Code plugin
    // cache as scripts/ without the plugin's own package.json, so Node has no
    // "type" field nearby and walks the directory tree to infer the module type —
    // printing a MODULE_TYPELESS_PACKAGE_JSON reparse warning on every invocation.
    // A package.json beside the scripts is the nearest ancestor Node finds, so it
    // reads them as ESM directly and the warning never fires.
    writeFileSync(join('scripts', 'package.json'), JSON.stringify({ type: 'module' }) + '\n');
    // The Read/Grep path gate hooks.json runs instead of node: a shell filter
    // that starts pre-tool-use.js only for a path that may name a credential
    // file. Generated from the same hint list the hook captures with.
    writeFileSync(join('scripts', 'path-gate.sh'), pathGateScript(), { mode: 0o755 });
    // The script hooks.json runs for a hook the server can run: it asks the
    // server and falls back to the node hook, so it is never the slower path.
    writeFileSync(join('scripts', 'hook-client.sh'), hookClientScript(PLUGIN_VERSION), {
      mode: 0o755,
    });
  },
});
