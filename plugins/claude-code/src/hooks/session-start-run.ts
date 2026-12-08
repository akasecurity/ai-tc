// The SessionStart hook's run, with its inputs handed in so a test can drive it.
// The entry (session-start.ts) reads stdin, the plugin manifest and the host's
// environment, and passes the session start, the reconcile trigger and the
// emitter this runs with.
import type { handleSessionStart } from '@akasecurity/plugin-runtime';
import {
  canReachVault,
  listAvailableCredentials,
  sessionStartNotice,
} from '@akasecurity/plugin-runtime';
import { loadConfig, type PluginConfig, recordSessionModel } from '@akasecurity/plugin-sdk';
import { resolveClaudeBilling } from '@akasecurity/plugin-sdk/account';
import type { AvailableCredential } from '@akasecurity/schema';
import { isVaultConsentValid, SOURCE_TOOL } from '@akasecurity/schema';

import { INSTALL_ROOT, PLUGIN_PACKAGE } from '../build-info.ts';
import type { triggerCoworkImport } from '../cowork-trigger.ts';
import { credentialBrief } from '../credentials/brief.ts';
import { saveCredentialLookups } from '../credentials/pasted.ts';
import type { triggerReconcile } from '../history/reconcile-trigger.ts';
import { sessionProtocolMarker } from '../protocol/marker.ts';
import { standingBrief } from '../protocol/notes.ts';
import { recordSessionStartAccount } from './account-stamp.ts';
import type { HookOutput } from './shared.ts';
import { getString } from './shared.ts';
import { warnIfStoreRedirected } from './store-health.ts';

export interface SessionStartDeps {
  /** The plugin's version: the manifest the hook command names, else the one beside the script. */
  readonly version: string | undefined;
  /** The surface the host names on its own subprocess environment, when it names one. */
  readonly harnessInterface: string | undefined;
  /** The user config directory CLAUDE_CONFIG_DIR names, when it names one. */
  readonly claudeConfigDir: string | undefined;
  readonly handleSessionStart: typeof handleSessionStart;
  readonly triggerReconcile: typeof triggerReconcile;
  readonly triggerCoworkImport: typeof triggerCoworkImport;
  readonly emit: (output: HookOutput) => Promise<void>;
  /** The clock the session's boundary and login view are stamped with; the entry passes none. */
  readonly now?: (() => number) | undefined;
  /** The credentials granted to this machine; the entry passes none and the attached client is asked. */
  readonly availableCredentials?:
    ((dataDir: string) => Promise<AvailableCredential[] | undefined>) | undefined;
  /** Whether the machine is attached with a usable key; the entry passes none and settings are read. */
  readonly canReachVault?: ((dataDir: string) => boolean) | undefined;
  /** Whether a tool call can be given a credential's value; the entry reads it from the host env. */
  readonly credentialHandlesCanBeSupplied?:
    ((settings: PluginConfig['settings']) => boolean) | undefined;
}

/** One SessionStart, from its parsed stdin payload (null when it did not parse). */
export async function runSessionStart(
  input: Record<string, unknown> | null,
  deps: SessionStartDeps,
): Promise<void> {
  const sessionId = input ? getString(input, 'session_id') : undefined;
  const cwd = (input ? getString(input, 'cwd') : undefined) ?? process.cwd();
  const transcriptPath = input ? getString(input, 'transcript_path') : undefined;
  // Read ONCE for the whole hook. Two reads of settings.json on this path can
  // disagree about `dataDir` — a settings write landing between them is all it
  // takes — and then the model marker and the reconcile trigger would be
  // written against two different homes.
  const config = loadConfig();
  // SessionStart is the ONLY event that carries the session's starting model,
  // and the harness does not always include it — so this is best-effort, and
  // `recordSessionModel` no-ops when it is absent. Recording it is what lets
  // UserPromptSubmit refuse the very FIRST turn of a session started on a
  // prohibited model; without it that turn has no transcript to read a model
  // from and is allowed through. SessionStart itself cannot block.
  recordSessionModel(config.dataDir, sessionId, input ? getString(input, 'model') : undefined);
  // The session's boundary, its inheritance on a resume and its login view,
  // recorded before the session start claims the session: a resume of an id
  // already claimed, or one stopped inside the session start, keeps its
  // boundary.
  const account = recordSessionStartAccount({
    config,
    sessionId,
    transcriptPath,
    cwd,
    source: input ? getString(input, 'source') : undefined,
    now: deps.now,
  });
  const { version } = deps;
  const result = await deps.handleSessionStart({
    sessionId,
    cwd,
    tool: SOURCE_TOOL.ClaudeCode,
    harnessVersion: version,
    // The install root rides with the identity on this path exactly as on the
    // reconciler's (pluginBuild()), so the installed version the posture block
    // reads never depends on which path won the hourly throttle.
    pluginBuild:
      version === undefined
        ? undefined
        : { package: PLUGIN_PACKAGE, version, installRoot: INSTALL_ROOT },
    // The surface this session is running on, when the host says. Folded into
    // the harness bag by the resolver and snapshotted as `harness_interface`;
    // absent when the host stamps nothing, which reads as unknown rather than
    // as a terminal session.
    harnessInterface: deps.harnessInterface,
    // The config directory the session is running from, so the config scan
    // reads the profile in use rather than ~/.claude.
    claudeConfigDir: deps.claudeConfigDir,
    // A session whose login is a work subscription, or cannot be told yet, leaves
    // its root to the reconcile: the session start leaves a stub with no attributes,
    // and the root is on disk only once a reconcile pass writes it. The pass keys it
    // by the account of the first reply it attributes to one; with none, by the
    // account the session is in when the pass ends; with neither, or once its holds
    // are spent, by the repository. While the session is in a work account whose key
    // is not in scope yet, the pass holds for it, and a held pass spawns its own
    // follow-ups, so the holds are spent within fifteen minutes even when no hook of
    // the session fires again. The session start still writes the root at once where
    // its repository is enrolled, and on a machine-wide attachment.
    rootAwaitsAccount: account.basis !== undefined || account.undetermined,
    // The basis the login view reached, given only for a work login.
    accountBasis: account.basis,
    billing: resolveClaudeBilling(config.provider.provider, cwd),
  });
  // A symlinked store path redirects the corpus without failing anything; say
  // so once per session. Collected rather than written to stderr: on this hook
  // it rides the systemMessage below with the other notices.
  const redirected: string[] = [];
  warnIfStoreRedirected(config, sessionId, (message) => redirected.push(message));
  // What the user sees at session start, once per session (each rides its own
  // once-per-session claim): where this session's activity goes, the
  // stale-session notice (a newer binary recorded the mirror, so this session's
  // plugin generation is outdated and its installed-pack writes are gated), the
  // warn-era notice, and the store-redirect warning. Shown as systemMessage,
  // the one SessionStart channel the host puts in front of the user: stderr
  // from a hook that exits 0 goes only to the debug log.
  const shown = sessionStartNotice(result, redirected);

  // Token-usage catch-up (safety net): after the inventory pass, trigger
  // the SAME throttled, detached reconcile for the just-opened session so a final
  // usage record that lagged the last Stop is picked up. SessionStart's payload
  // carries `transcript_path` too, so no path reconstruction. Behind the shared
  // reconcile throttle (so it never piles onto a recent Stop spawn) and fully
  // best-effort — a missing path or any error just skips it, the Stop path covers it.
  if (sessionId !== undefined && transcriptPath !== undefined) {
    deps.triggerReconcile(config.dataDir, sessionId, transcriptPath);
  }
  // Cowork catch-up: the same detached, throttled import the Stop hook starts.
  deps.triggerCoworkImport(config.dataDir, { coworkImport: config.settings.coworkImport });

  // Standing vault-protocol brief: only when the user has granted vault
  // consent does this hook give the model anything — the brief teaches the
  // model what a pointer is and carries the per-session authenticity marker.
  // Without consent the vault is inert, and only the user notice (if any) goes
  // out. On an attached machine with granted credentials, a note naming their
  // handles rides alongside; it is skipped on any failure.
  const briefs: string[] = [];
  if (isVaultConsentValid(config.settings.vaultConsent)) {
    briefs.push(
      standingBrief({
        marker: sessionProtocolMarker(config.dataDir, sessionId),
        inlineReveal: config.settings.vaultInlineReveal,
      }),
    );
  }
  // Handles are offered only where a tool call can be given their values; elsewhere the
  // saved lookups are cleared, so no pasted value is swapped for a handle.
  let credentials: string | undefined;
  if (deps.credentialHandlesCanBeSupplied?.(config.settings) ?? true) {
    credentials = await availableCredentialsBrief(config.dataDir, deps);
  } else {
    clearCredentialLookups(config.dataDir);
  }
  if (credentials !== undefined) briefs.push(credentials);
  if (briefs.length > 0) {
    await deps.emit({
      hookSpecificOutput: {
        hookEventName: 'SessionStart',
        additionalContext: briefs.join('\n\n'),
      },
      ...(shown === undefined ? {} : { systemMessage: shown }),
    });
  } else if (shown !== undefined) {
    await deps.emit({ systemMessage: shown });
  }
}

function clearCredentialLookups(dataDir: string): void {
  try {
    saveCredentialLookups(dataDir, []);
  } catch {
    // A file left behind only keeps a pasted value's swap.
  }
}

async function availableCredentialsBrief(
  dataDir: string,
  deps: SessionStartDeps,
): Promise<string | undefined> {
  try {
    const available = deps.availableCredentials
      ? await deps.availableCredentials(dataDir)
      : await listAvailableCredentials({ dataDir });
    if (available === undefined) {
      // Saved lookups are cleared when the machine cannot reach the vault, and kept when an
      // attached deployment did not answer.
      if (!(deps.canReachVault ?? canReachVault)(dataDir)) clearCredentialLookups(dataDir);
      return undefined;
    }
    try {
      saveCredentialLookups(dataDir, available);
    } catch {
      // Without the file a pasted credential is only not recognised.
    }
    return credentialBrief(available);
  } catch {
    return undefined;
  }
}
