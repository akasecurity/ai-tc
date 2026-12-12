import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { posix } from 'node:path';

import { dataDir, ensureDataDirSync, writeOwnerOnlyFileSync } from '@akasecurity/persistence';

import { runCapture } from './exec.ts';
import type { Reinvocation } from './self-exec.ts';
import { reinvokeArgv } from './self-exec.ts';

// `triggerHistorySync` (@akasecurity/plugin-runtime) drains the outbox from
// SessionStart, throttled to once per five minutes — but only a HOST opening
// a session ever calls it. A machine that stays attached without one, or
// whose sessions are all short, never drains. This installs a per-user
// scheduler that periodically re-invokes `aka sync-history --run` on its own,
// so delivery does not depend on a session ever reopening.
//
// MACOS ONLY, today. The credential `aka attach` writes is per-user-home-scoped
// (~/.aka/settings/control-plane-credential.json, 0600 — see
// @akasecurity/persistence's control-plane-credential.ts), so the right
// primitive on every platform is a PER-USER one: a LaunchAgent here, a
// per-user Scheduled Task on Windows, a `systemd --user` timer on Linux. Only
// the first exists so far; the other two stay a deliberate no-op rather than
// guess at a shape nobody has built and tested.

// Not exported: it is a prefix `backgroundSyncLabel` builds on, not a label
// any caller should use on its own — a consumer that read the name and
// bootout'd `gui/<uid>/com.akasecurity.aka.background-sync` would target
// nothing, since every real job's label carries the per-base hash suffix.
const BACKGROUND_SYNC_LABEL = 'com.akasecurity.aka.background-sync';

// Coarser than plugin-runtime's HISTORY_SYNC_THROTTLE_MS (5 min) on purpose:
// this path exists for when nothing else is running the drain, not to compete
// with a session that already is.
export const BACKGROUND_SYNC_INTERVAL_SECONDS = 30 * 60;

// The prefix `coworkImportLabel` builds on; not exported for the same reason
// as BACKGROUND_SYNC_LABEL.
const COWORK_IMPORT_LABEL = 'com.akasecurity.aka.cowork-import';

/** How often the scheduled Cowork import runs. */
export const COWORK_IMPORT_INTERVAL_SECONDS = 30 * 60;

export interface BackgroundScheduleDeps {
  platform?: NodeJS.Platform;
  homeDir?: () => string;
  reinvoke?: (
    subcommand: string,
    extraArgs?: string[],
  ) => { command: string; args: string[] } | null;
  readFile?: (path: string) => string | null;
  writeFile?: (path: string, data: string) => void;
  mkdir?: (dir: string) => void;
  removeFile?: (path: string) => void;
  runLaunchctl?: (args: string[]) => boolean;
  /**
   * Runs launchctl and returns its exit status and stderr; the status is null
   * when it could not be run or did not finish (a missing binary, a permission
   * error, a timeout). `timeoutMs` is the bound the caller asks for; a probe
   * that ignores it may take one argument.
   */
  launchctlProbe?: (args: string[], timeoutMs: number) => LaunchctlAnswer;
  /**
   * Starting the detached child. Injectable for the same reason every other
   * boundary here is: without it a test of the argv actually spawns a process,
   * and the only thing it could then assert is that spawning did not throw.
   */
  startDetached?: (command: string, args: readonly string[]) => void;
  /** Whether the `aka` command can be found at all. Injectable, like the spawn. */
  probeCli?: (command: string) => boolean;
  /** The command that drives the CLI. Injectable so a test need not have one. */
  akaCommand?: string;
  /** The absolute path a shell resolves a command name to; undefined when none. */
  locateCli?: (command: string) => string | undefined;
  /**
   * Resolving a path through every symlink. Injectable so a test can point it
   * at a temp directory; the default falls back to the path as given when it
   * cannot be resolved.
   */
  realpath?: (path: string) => string;
}

/** How many failed self-checks in a row remove the job. */
export const BACKGROUND_SYNC_MAX_FAILURES = 3;

/**
 * The ProgramArguments the LaunchAgent runs: `/bin/sh -c` with a self-check
 * in front of the real command.
 *
 * The check runs the command only while its executable, its entry script (on
 * a plain-node install) and the AKA home all still exist. A passing check
 * clears the failure counter and runs the command.
 *
 * A failing check counts the failure in `failures` and exits. Only the
 * `BACKGROUND_SYNC_MAX_FAILURES`th failure in a row removes the job: the job
 * deletes the counter and its own plist and boots itself out, rather than
 * failing every half hour for as long as the user stays logged in. So an AKA
 * home on a volume that is briefly unmounted, or a binary that is briefly
 * missing, survives as long as it is back within that many runs. Once the job
 * is removed, nothing restores it until the next `aka attach` writes the
 * plist again. The plist is removed BEFORE the bootout, since the bootout
 * ends this very process.
 *
 * The counter lives outside the AKA home, since a missing home is one of the
 * failures it counts. Anything in it other than a plain number counts as 0,
 * and so does a number with a leading zero, which shell arithmetic would
 * otherwise read as octal (`010` is 8, and `08` aborts the script).
 *
 * A counter that cannot be written disables removal, on purpose: each run
 * then counts its failure as the first, and the job stays in place, failing
 * every interval. On a machine where that directory is unwritable, deleting
 * the user's job is the more destructive choice. Nothing reports this state.
 *
 * The real command reaches the script as positional parameters (`"$@"`), so
 * none of it is spliced into the script text except through `shQuote`.
 */
export function backgroundSyncProgramArguments(
  label: string,
  plist: string,
  failures: string,
  base: string,
  command: string,
  args: readonly string[],
  entry: string | undefined,
): string[] {
  const checks = [
    `[ -x ${shQuote(command)} ]`,
    ...(entry === undefined ? [] : [`[ -f ${shQuote(entry)} ]`]),
    `[ -d ${shQuote(base)} ]`,
  ].join(' && ');
  const counter = shQuote(failures);
  const script =
    `if ${checks}; then rm -f ${counter}; exec "$@"; fi; ` +
    `${failureCountScript(failures)} ` +
    `rm -f ${counter} ${shQuote(plist)}; ` +
    `exec /bin/launchctl bootout "gui/$(id -u)/"${shQuote(label)}`;
  return ['/bin/sh', '-c', script, label, command, ...args];
}

/**
 * The shell fragment both scheduled jobs run after a failed self-check: it adds
 * one to the count in `failures` and, below {@link BACKGROUND_SYNC_MAX_FAILURES},
 * writes the count back and exits 0. Only at the maximum does it fall through to
 * whatever follows it, which removes the job. See
 * {@link backgroundSyncProgramArguments} for how the count is read.
 */
function failureCountScript(failures: string): string {
  const counter = shQuote(failures);
  return (
    `n=$(cat ${counter} 2>/dev/null); ` +
    `case "$n" in ''|*[!0-9]*|0?*) n=0;; esac; ` +
    `n=$((n + 1)); ` +
    `if [ "$n" -lt ${String(BACKGROUND_SYNC_MAX_FAILURES)} ]; then ` +
    `mkdir -p ${shQuote(posix.dirname(failures))} && echo "$n" > ${counter}; exit 0; fi;`
  );
}

function launchAgentsDir(deps: BackgroundScheduleDeps): string {
  // POSIX always, not the host's native separator: every caller here is
  // already gated to a real macOS host by the darwin check in the two
  // exported functions, so the path this builds is a POSIX path regardless
  // of which OS the TEST SUITE happens to run on.
  return posix.join((deps.homeDir ?? homedir)(), 'Library', 'LaunchAgents');
}

/**
 * The launchd label for a given AKA home — and therefore the plist's
 * filename, and the target of every `bootout`/`bootstrap` call against it.
 *
 * `launchAgentsDir` cannot vary by `base`: launchd loads a LaunchAgent only
 * from the REAL user's `~/Library/LaunchAgents`, which every `--home` shares.
 * So the path alone cannot give a non-default home its own slot the way it
 * does for every other AKA artifact — a machine attached against the real
 * `~/.aka` and then again against `--home /tmp/scratch` would otherwise write
 * both plists to the same file, bouncing the first job and, on detach,
 * booting out and deleting the LaunchAgent for whichever home did not ask.
 * The label carries that distinction instead, suffixed with a short hash of
 * `base` so two homes never collide.
 */
export function backgroundSyncLabel(base: string): string {
  return hashedLabel(BACKGROUND_SYNC_LABEL, base);
}

/**
 * The launchd label of the scheduled Cowork import for a given AKA home: the
 * same per-base hash scheme as `backgroundSyncLabel`, under its own prefix, so
 * the two jobs never share a plist or a bootout target.
 */
export function coworkImportLabel(base: string): string {
  return hashedLabel(COWORK_IMPORT_LABEL, base);
}

function hashedLabel(prefix: string, base: string): string {
  return `${prefix}.${createHash('sha256').update(base).digest('hex').slice(0, 12)}`;
}

function plistPathFor(label: string, deps: BackgroundScheduleDeps): string {
  return posix.join(launchAgentsDir(deps), `${label}.plist`);
}

/**
 * Where the job counts its failed self-checks. Outside `~/Library/LaunchAgents`,
 * which launchd scans for jobs, and outside the AKA home, whose absence is one
 * of the failures being counted.
 */
function failuresPath(label: string, deps: BackgroundScheduleDeps): string {
  return posix.join(
    (deps.homeDir ?? homedir)(),
    'Library',
    'Application Support',
    'com.akasecurity.aka',
    `${label}.failures`,
  );
}

function escapeXml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

// Exported so the test that pins the plist SHAPE and the code that writes it
// read the same string, rather than a second hand-typed copy drifting from it.
export function renderPlist(
  label: string,
  programArguments: readonly string[],
  intervalSeconds: number = BACKGROUND_SYNC_INTERVAL_SECONDS,
): string {
  const args = programArguments.map((a) => `    <string>${escapeXml(a)}</string>`).join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${escapeXml(label)}</string>
  <key>ProgramArguments</key>
  <array>
${args}
  </array>
  <key>StartInterval</key>
  <integer>${String(intervalSeconds)}</integer>
  <key>RunAtLoad</key>
  <false/>
  <key>ProcessType</key>
  <string>Background</string>
</dict>
</plist>
`;
}

function defaultReadFile(path: string): string | null {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return null;
  }
}

function defaultRunLaunchctl(args: string[]): boolean {
  return runCapture('launchctl', args).ok;
}

/** What one launchctl run answered: its exit status (null when it did not finish) and stderr. */
export interface LaunchctlAnswer {
  status: number | null;
  stderr: string;
}

/**
 * The bound on every `launchctl print` probe. Each one is on a path a person
 * waits on (a Settings render, `aka cowork disable`, `aka detach`), and an
 * answer that does not come in time is read as the unhealthy state, which is
 * the safe reading.
 */
export const LAUNCHCTL_PROBE_TIMEOUT_MS = 2_000;

function defaultLaunchctlProbe(args: string[], timeoutMs: number): LaunchctlAnswer {
  const run = spawnSync('launchctl', args, {
    encoding: 'utf8',
    stdio: ['ignore', 'ignore', 'pipe'],
    timeout: timeoutMs,
  });
  return {
    status: run.error === undefined ? run.status : null,
    stderr: typeof run.stderr === 'string' ? run.stderr : '',
  };
}

// How `launchctl print gui/<uid>/<label>` answers for a label launchd does not
// know, as observed on macOS: exit status 113, with stderr
//   Bad request.
//   Could not find service "<label>" in domain for user gui: <uid>
// (`launchctl bootout` of the same label exits 3, "Boot-out failed: 3: No such
// process".) Either the status or the stderr line counts as not loaded.
const LAUNCHCTL_NO_SUCH_SERVICE = 113;
const LAUNCHCTL_NO_SUCH_SERVICE_TEXT = 'Could not find service';

// `process.getuid` is POSIX-only and typed as optional on a Windows-inclusive
// lib target. Both callers are already gated to darwin before this runs, so
// the fallback below is unreachable in practice — kept rather than asserted
// away, since this whole module is best-effort and a launchctl call built
// from a wrong-but-well-formed domain fails no worse than one never made.
function guiDomain(): string {
  const getuid = (process as { getuid?: () => number }).getuid;
  return `gui/${String(typeof getuid === 'function' ? getuid() : 0)}`;
}

/**
 * What starting a drain pass by hand could not do.
 *
 * `spawn-failed` is the process refusing to start at all; `no-cli-entry` is the
 * plain-node case where there is no entry script to re-invoke (see self-exec).
 * Both are REPORTED rather than swallowed, unlike the passive callers of the
 * same argv — a scheduler that cannot install and a cache that cannot refresh
 * are best-effort background work, while a control somebody pressed owes them an
 * answer.
 */
function defaultStartDetached(command: string, args: readonly string[]): void {
  // Detached with its output discarded, so the pass outlives whatever started
  // it — a dashboard request, or a command that has already printed.
  const child = spawn(command, [...args], { detached: true, stdio: 'ignore' });
  // A spawn failure arrives on this event, not as a throw, and a `ChildProcess`
  // with no `error` listener re-raises it as an uncaught exception — which in a
  // dashboard request would take down the server over a pass that did not
  // start. There is nothing to tell: the child is detached and unwatched by
  // design, and the probe above has already answered the case a user can act on.
  child.on('error', () => undefined);
  child.unref();
}

/** The command that drives the CLI, as a user's shell resolves it. */
const AKA_COMMAND = 'aka';

/**
 * How long the presence probe may take before it is treated as present.
 *
 * A missing command comes back at once — `spawnSync` reports ENOENT without
 * running anything — so this bounds only the case where something called `aka`
 * exists and is slow to answer. That resolves to "present", which is the
 * fail-open direction: the worst case is a pass that starts and does nothing,
 * against the alternative of refusing a machine that is fine.
 */
const CLI_PROBE_TIMEOUT_MS = 5_000;

function defaultProbeCli(command: string): boolean {
  const probe = spawnSync(command, ['--version'], {
    stdio: 'ignore',
    timeout: CLI_PROBE_TIMEOUT_MS,
  });
  // ONLY absence counts as absent. A non-zero exit, a timeout, a version this
  // build does not recognise — all of them mean something by that name is
  // installed, and none of them is a thing to tell a user about the button they
  // just pressed.
  return (probe.error as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT';
}

export type SyncRunStart =
  { started: true } | { started: false; reason: 'no-cli-entry' | 'spawn-failed' };

/**
 * Start one drain pass now, in a child that outlives this process.
 *
 * NAMES THE `aka` COMMAND, and does NOT re-invoke this executable the way the
 * scheduler above does. That difference is the whole of this function's
 * correctness, and it was found by pressing the button rather than by any test:
 *
 * `reinvokeArgv` re-runs THIS process's entry script, which is right for the
 * CLI installing its own scheduler and wrong for the only caller this has — a
 * dashboard Server Action. On the shipped path the dashboard server does run
 * inside the CLI process, so re-invocation happens to work; in a development
 * workspace Next is spawned directly, `process.argv[1]` is Next's own bin, and
 * re-invoking "this executable" spawns Next with a subcommand it has never
 * heard of. That spawn SUCCEEDS. The action reported that a pass had started,
 * nothing ran, and the panel sat there — the exact failure this whole surface
 * exists to make impossible.
 *
 * Naming the command is correct on both paths, because a machine that has the
 * CLI has it on PATH — that is how the pass gets run by hand, and how the
 * scheduler's own argv was built in the first place.
 *
 * NO PLATFORM GATE, unlike its neighbour. That one is gated because a LaunchAgent
 * is a macOS object and there is nothing to install elsewhere; this spawns a
 * child, which every platform has. Copying the gate would make the control a
 * silent no-op on Linux and Windows.
 *
 * `started: true` means the CHILD WAS SPAWNED, and deliberately claims nothing
 * beyond that. The child is detached with its output discarded, so nothing here
 * can see whether the pass ran, was refused by a closed breaker, or found the
 * lease already held. A surface that needs to know watches the store instead —
 * a real pass takes the lease, and one that never appears is one that never
 * started, whatever the reason.
 */
export function triggerHistorySyncRun(
  base: string,
  deps: BackgroundScheduleDeps = {},
): SyncRunStart {
  const command = deps.akaCommand ?? AKA_COMMAND;
  // BEFORE the spawn, because a spawn that cannot find its command fails
  // asynchronously — long after this has returned — and a control that reported
  // success for it would be the bug this function was rewritten to remove.
  if (!(deps.probeCli ?? defaultProbeCli)(command)) {
    return { started: false, reason: 'no-cli-entry' };
  }
  try {
    (deps.startDetached ?? defaultStartDetached)(command, [
      'sync-history',
      '--run',
      '--home',
      base,
    ]);
    return { started: true };
  } catch {
    return { started: false, reason: 'spawn-failed' };
  }
}

/**
 * Install (or refresh) the LaunchAgent, best-effort. Called from `aka attach`
 * once the attachment itself has been written successfully — this never
 * blocks or fails the attach, and a machine it cannot reach still has
 * SessionStart's own drain.
 *
 * IDEMPOTENT: a plist byte-identical to what would be written is left alone
 * and launchctl is not re-invoked, so a routine re-attach to the same
 * deployment (rotating a key) costs nothing extra. A plist that differs — the
 * binary moved, `--home` changed — is rewritten and the running job is
 * bounced so it picks up the new ProgramArguments; launchctl does not reload
 * a loaded job's argv from a plist it was never told changed.
 *
 * Returns false when the job could not be scheduled (launchd refused it, or a
 * step threw), so the caller can say so. True means not known to be
 * unscheduled, not that launchd holds the job: it is returned when launchd
 * accepted the bootstrap, when the plist on disk was already current (launchd
 * is not asked), when launchd still holds an earlier copy of the job that a
 * bootout could not remove, on a plain-node install with no resolvable entry
 * script (nothing is written), and where this platform has no job to schedule.
 */
export function installBackgroundSync(base: string, deps: BackgroundScheduleDeps = {}): boolean {
  try {
    if ((deps.platform ?? process.platform) !== 'darwin') return true;
    const reinvoke = (deps.reinvoke ?? reinvokeArgv)('sync-history', ['--run', '--home', base]);
    // Plain-node with no resolvable entry script (see self-exec.ts) — nothing
    // to schedule a re-invocation of.
    if (reinvoke === null) return true;

    // Resolved through every symlink before it is baked into the plist. A
    // node installed by a version manager such as fnm runs from a per-shell
    // symlink directory that is deleted when the installing shell exits; the
    // job outlives that shell, so it must name the binary the link points at.
    // The entry script, on a plain-node install, gets the same treatment.
    const realpath = deps.realpath ?? realPathOrSelf;
    const command = realpath(reinvoke.command);
    const [first, ...rest] = reinvoke.args;
    const entry = first !== undefined && first !== 'sync-history' ? realpath(first) : undefined;
    const args = entry === undefined ? reinvoke.args : [entry, ...rest];

    const label = backgroundSyncLabel(base);
    const path = plistPathFor(label, deps);
    const failures = failuresPath(label, deps);
    const content = renderPlist(
      label,
      backgroundSyncProgramArguments(label, path, failures, base, command, args, entry),
    );
    // Every attach starts the job with a clean count, whether or not the
    // plist itself changes below.
    try {
      removeFileAt(failures, deps);
    } catch {
      // A stale count can only bring an early self-removal; skipping the
      // install over it would leave no scheduler at all.
    }
    // Content-based idempotency: a plist byte-identical to what would be
    // written is left alone and launchctl is not re-invoked. This can only
    // see the FILE, not whether launchd still has the job loaded — a job
    // unloaded out from under an unchanged plist (`launchctl bootout` run by
    // hand, or any future path that unloads without removing the file) is not
    // re-bootstrapped by a later re-attach until something else changes the
    // plist. Self-healing at next login, when launchd re-reads the directory.
    if ((deps.readFile ?? defaultReadFile)(path) === content) return true;

    (
      deps.mkdir ??
      ((dir: string) => {
        mkdirSync(dir, { recursive: true });
      })
    )(launchAgentsDir(deps));
    (
      deps.writeFile ??
      ((p: string, data: string) => {
        writeFileSync(p, data);
      })
    )(path, content);

    const domain = guiDomain();
    const launchctl = deps.runLaunchctl ?? defaultRunLaunchctl;
    const target = `${domain}/${label}`;
    // Unconditional bootout before bootstrap: the first install has nothing
    // loaded (a harmless no-op refusal), and a refresh must replace an
    // already-loaded job rather than leave it running under its old argv. Its
    // result is read only when the bootstrap below is refused.
    const bootedOut = launchctl(['bootout', target]);
    if (launchctl(['bootstrap', domain, path])) return true;

    // A bootout that failed while launchd still holds the label makes the
    // bootstrap refuse as "already loaded". The earlier job keeps running, and
    // the plist just written is kept so the next login loads it.
    if (!bootedOut && launchctl(['print', target])) {
      process.stderr.write(
        `[aka] background-sync: launchd still holds an earlier ${label}; the new job ` +
          `loads at next login, or run \`launchctl bootout ${target}\` and then ` +
          `\`launchctl bootstrap ${domain} ${path}\`\n`,
      );
      return true;
    }

    // launchd refused the plist (a malformed plist, "Bootstrap failed: 5:
    // Input/output error") and holds no job for the label. The plist is
    // removed: left in place, it would match the next attempt's content and
    // short-circuit the check above, so every later install would report a job
    // that launchd never loaded.
    process.stderr.write(`[aka] background-sync: launchctl bootstrap failed for ${label}\n`);
    try {
      removeFileAt(path, deps);
    } catch {
      process.stderr.write(
        `[aka] background-sync: could not remove ${path} after launchd refused it; ` +
          'remove it by hand, then run `aka attach` again\n',
      );
    }
    return false;
  } catch {
    // Best-effort — see the doc comment above. Nothing was scheduled.
    return false;
  }
}

/**
 * Write a LaunchAgent plist and (re)load it, for the Cowork import job; it
 * follows `installBackgroundSync`'s idempotency and reload behaviour. Returns
 * false when launchd refused the bootstrap and holds no job for the label, and
 * true when it loaded the job, when the plist was already current, or when
 * launchd still holds an earlier copy of the job that a bootout could not
 * remove (the plist is kept, and loads at next login). `reload` loads a
 * current plist again rather than skipping it.
 */
function loadLaunchAgent(
  label: string,
  content: string,
  jobName: string,
  deps: BackgroundScheduleDeps,
  reload = false,
): boolean {
  const path = plistPathFor(label, deps);
  // Content-based idempotency: a plist byte-identical to what would be
  // written is left alone and launchctl is not re-invoked. This can only
  // see the FILE, not whether launchd still has the job loaded — a job
  // unloaded out from under an unchanged plist (`launchctl bootout` run by
  // hand, or any future path that unloads without removing the file) is not
  // re-bootstrapped by a later re-attach until something else changes the
  // plist. Self-healing at next login, when launchd re-reads the directory.
  if (!reload && (deps.readFile ?? defaultReadFile)(path) === content) return true;

  (
    deps.mkdir ??
    ((dir: string) => {
      mkdirSync(dir, { recursive: true });
    })
  )(launchAgentsDir(deps));
  (
    deps.writeFile ??
    ((p: string, data: string) => {
      writeFileSync(p, data);
    })
  )(path, content);

  const domain = guiDomain();
  const launchctl = deps.runLaunchctl ?? defaultRunLaunchctl;
  const target = `${domain}/${label}`;
  // Unconditional bootout before bootstrap: the first install has nothing
  // loaded (a harmless no-op refusal), and a refresh must replace an
  // already-loaded job rather than leave it running under its old argv. Its
  // result is read only when the bootstrap below is refused.
  const bootedOut = launchctl(['bootout', target]);
  if (launchctl(['bootstrap', domain, path])) return true;

  // A bootout that failed while launchd still holds the label makes the
  // bootstrap refuse as "already loaded". The earlier job keeps running, and
  // the plist just written is kept so the next login loads it.
  if (!bootedOut && launchctl(['print', target])) {
    process.stderr.write(
      `[aka] ${jobName}: launchd still holds an earlier ${label}; the new job ` +
        `loads at next login, or run \`launchctl bootout ${target}\` and then ` +
        `\`launchctl bootstrap ${domain} ${path}\`\n`,
    );
    return true;
  }

  // launchd refused the plist (a malformed plist, "Bootstrap failed: 5:
  // Input/output error") and holds no job for the label.
  process.stderr.write(`[aka] ${jobName}: launchctl bootstrap failed for ${label}\n`);
  return false;
}

function removeFileAt(path: string, deps: BackgroundScheduleDeps): void {
  (
    deps.removeFile ??
    ((p: string) => {
      rmSync(p, { force: true });
    })
  )(path);
}

/**
 * Remove a LaunchAgent's plist, then boot it out. The plist goes first because
 * the caller may be the job itself, which the bootout ends; a plist left behind
 * would load the job again at the next login. The bootout runs even when the
 * plist cannot be removed. Returns false when the plist could not be removed or
 * the job may still be loaded after the bootout: a refused bootout is checked
 * with `launchctl print`, and only its answer that launchd does not know the job
 * counts as unloaded; a probe that could not run reports false.
 */
function unloadLaunchAgent(label: string, deps: BackgroundScheduleDeps): boolean {
  const path = plistPathFor(label, deps);
  const launchctl = deps.runLaunchctl ?? defaultRunLaunchctl;
  const target = `${guiDomain()}/${label}`;
  let removed = true;
  try {
    removeFileAt(path, deps);
  } catch {
    removed = false;
  }
  const unloaded = launchctl(['bootout', target]) || notLoaded(target, deps);
  return removed && unloaded;
}

// Whether launchd answers that it does not know `target`. Any other answer, or
// a probe that could not run, is not taken as "not loaded". `coworkImportRefused`
// reads an unrun probe the other way round (the refusal stands): in both, an
// unknown answer never claims the healthy state.
function notLoaded(target: string, deps: BackgroundScheduleDeps): boolean {
  const answer = (deps.launchctlProbe ?? defaultLaunchctlProbe)(
    ['print', target],
    LAUNCHCTL_PROBE_TIMEOUT_MS,
  );
  if (answer.status === null) return false;
  return (
    answer.status === LAUNCHCTL_NO_SUCH_SERVICE ||
    answer.stderr.includes(LAUNCHCTL_NO_SUCH_SERVICE_TEXT)
  );
}

/**
 * Remove the LaunchAgent, best-effort. Called from both surfaces that detach
 * a machine — `aka detach`, alongside every other piece of
 * attachment-derived state (see `clearAttachmentDerivedState`), and the
 * dashboard's own detach action — this is not one of the files
 * `clearAttachmentDerivedState` removes, since a LaunchAgent plist does not
 * live under the AKA data dir it sweeps. `base` must be the SAME home that
 * was passed to `installBackgroundSync`, since it is what the label (and so
 * the plist filename and bootout target) is keyed on.
 */
export function uninstallBackgroundSync(base: string, deps: BackgroundScheduleDeps = {}): void {
  try {
    if ((deps.platform ?? process.platform) !== 'darwin') return;
    (deps.runLaunchctl ?? defaultRunLaunchctl)([
      'bootout',
      `${guiDomain()}/${backgroundSyncLabel(base)}`,
    ]);
    removeFileAt(plistPathFor(backgroundSyncLabel(base), deps), deps);
    removeFileAt(failuresPath(backgroundSyncLabel(base), deps), deps);
  } catch {
    // Best-effort — see installBackgroundSync.
  }
}

/**
 * Quote one value for a POSIX shell: wrapped in single quotes, with each
 * embedded `'` written as `'\''` (close, escaped quote, reopen). Nothing inside
 * single quotes is expanded, so the shell reads the value back byte for byte.
 */
export function shQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

/** The path a symlink chain ends at, or the path as given when it cannot be resolved. */
function realPathOrSelf(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
}

/** The arguments the scheduled Cowork import passes after the subcommand. */
function coworkImportArgs(base: string): string[] {
  return ['import', '--scheduled', '--home', base];
}

/**
 * The `/bin/sh -c` script the Cowork import job runs.
 *
 * It runs the import only while the AKA home is a directory and the command
 * (and, in the plain-node shape, its entry script) still exists; a passing
 * check clears the failure counter. A failing check is counted the same way as
 * the sync job's (see {@link backgroundSyncProgramArguments}), in a counter of
 * its own, so a home or binary that is briefly missing survives as long as it
 * is back within {@link BACKGROUND_SYNC_MAX_FAILURES} runs. At the maximum the
 * job removes itself: it deletes the counter and its own plist, then boots
 * itself out. The plist goes first because the bootout ends this script's
 * process.
 */
function coworkImportScript(input: {
  base: string;
  command: string;
  entry: string | undefined;
  argv: readonly string[];
  bootoutTarget: string;
  plistPath: string;
  failuresPath: string;
}): string {
  const checks = [`[ -d ${shQuote(input.base)} ]`, `[ -x ${shQuote(input.command)} ]`];
  if (input.entry !== undefined) checks.push(`[ -f ${shQuote(input.entry)} ]`);
  const counter = shQuote(input.failuresPath);
  return [
    `if ${checks.join(' && ')}; then`,
    `  rm -f ${counter}`,
    `  exec ${input.argv.map(shQuote).join(' ')}`,
    'fi',
    failureCountScript(input.failuresPath),
    `rm -f ${counter} ${shQuote(input.plistPath)}`,
    `launchctl bootout ${shQuote(input.bootoutTarget)}`,
    '',
  ].join('\n');
}

// The absolute path `/bin/sh` resolves `command` to on this process's PATH, or
// undefined when it resolves to nothing, or to something that is not a file
// path (an alias or a function). The name is passed as a positional argument,
// never spliced into the script.
function defaultLocateCli(command: string): string | undefined {
  const found = spawnSync('/bin/sh', ['-c', 'command -v -- "$1"', 'sh', command], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
    timeout: CLI_PROBE_TIMEOUT_MS,
  });
  if (found.status !== 0 || typeof found.stdout !== 'string') return undefined;
  const path = found.stdout.trim();
  return path.startsWith('/') ? path : undefined;
}

// Whether a file starts with `#!`: a script its interpreter has to run.
function isScript(path: string): boolean {
  let fd: number | undefined;
  try {
    fd = openSync(path, 'r');
    const head = Buffer.alloc(2);
    return readSync(fd, head, 0, 2, 0) === 2 && head.toString('latin1') === '#!';
  } catch {
    return false;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/**
 * A re-invocation of the `aka` command on PATH, for a caller that is not the
 * CLI itself (the dashboard), where this process's own entry script is not
 * `aka`: under a development dashboard it is Next's. The command is resolved to
 * its real path. A script (an npm install's launcher) is run under this
 * process's node, as the plain-node shape, since a scheduled job's PATH may not
 * hold the node its `#!` line names. Undefined when no `aka` resolves.
 */
export function akaCommandReinvocation(
  deps: BackgroundScheduleDeps = {},
): ((subcommand: string, extraArgs?: string[]) => Reinvocation | null) | undefined {
  const located = (deps.locateCli ?? defaultLocateCli)(deps.akaCommand ?? AKA_COMMAND);
  if (located === undefined) return undefined;
  const real = realPathOrSelf(located);
  const script = isScript(real);
  return (subcommand, extraArgs = []) =>
    script
      ? { command: process.execPath, args: [real, subcommand, ...extraArgs] }
      : { command: real, args: [subcommand, ...extraArgs] };
}

/**
 * Install (or refresh) the LaunchAgent that runs `aka cowork import --scheduled`
 * for `base` every COWORK_IMPORT_INTERVAL_SECONDS, best-effort and macOS only.
 *
 * The command and entry script are written as their resolved real paths, so a
 * job installed from a shell whose PATH runs through a per-shell symlink
 * directory keeps working after that shell exits. Idempotent in the same way
 * as `installBackgroundSync`. Returns whether the job is in place: false off
 * macOS, when there is no command to run, when `base` or the command holds a
 * control character (nothing is written then), or when a step threw.
 */
export function installCoworkImport(base: string, deps: BackgroundScheduleDeps = {}): boolean {
  try {
    if ((deps.platform ?? process.platform) !== 'darwin') return false;
    if (hasControlCharacter(base)) return false;
    const extraArgs = coworkImportArgs(base);
    const reinvoke = (deps.reinvoke ?? reinvokeArgv)('cowork', extraArgs);
    if (reinvoke === null) return false;

    // The plain-node shape carries the entry script ahead of the subcommand.
    const hasEntry = reinvoke.args.length === extraArgs.length + 2;
    const command = realPathOrSelf(reinvoke.command);
    const entry = hasEntry ? realPathOrSelf(reinvoke.args[0] ?? '') : undefined;
    const rest = hasEntry ? reinvoke.args.slice(1) : reinvoke.args;
    const argv = entry === undefined ? [command, ...rest] : [command, entry, ...rest];
    if (argv.some(hasControlCharacter)) return false;

    const label = coworkImportLabel(base);
    const failures = failuresPath(label, deps);
    const script = coworkImportScript({
      base,
      command,
      entry,
      argv,
      bootoutTarget: `${guiDomain()}/${label}`,
      plistPath: plistPathFor(label, deps),
      failuresPath: failures,
    });
    // Every install starts the job with a clean count, whether or not the
    // plist itself changes below.
    try {
      removeFileAt(failures, deps);
    } catch {
      // A stale count can only bring an early self-removal; skipping the
      // install over it would leave no scheduler at all.
    }
    // A refusal recorded by an earlier install makes this one load the plist
    // again even when it is unchanged, since launchd did not load it then.
    const loaded = loadLaunchAgent(
      label,
      renderPlist(label, ['/bin/sh', '-c', script], COWORK_IMPORT_INTERVAL_SECONDS),
      'cowork-import',
      deps,
      coworkImportRefused(base, deps),
    );
    recordRefusal(base, !loaded, deps);
    // A plist launchd refused is removed, so it does not read as an installed
    // job and the next install writes and loads it again. One that cannot be
    // removed is reported and left in place; the refusal recorded above makes
    // the next install load it again rather than take it as current.
    if (!loaded) {
      const path = plistPathFor(label, deps);
      try {
        removeFileAt(path, deps);
      } catch {
        process.stderr.write(
          `[aka] cowork-import: could not remove ${path} after launchd refused it; ` +
            'remove it by hand, then run `aka cowork enable`\n',
        );
      }
    }
    return loaded;
  } catch {
    // Best-effort, like installBackgroundSync.
    return false;
  }
}

// Whether `value` holds a C0 control character or DEL. A plist string cannot
// carry most of them, and a newline would split the job's shell script.
function hasControlCharacter(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

// The marker under the AKA data directory that records launchd refusing the
// Cowork import job. It lives there rather than beside the plist, since a plist
// that could not be removed is usually in a directory that cannot be written.
function refusalPath(base: string): string {
  return posix.join(dataDir(base), 'cowork-import-job-refused');
}

// Writes or clears the refusal marker. Best-effort: a marker that cannot be
// written is reported, since the next install would then take an unchanged
// plist as current.
function recordRefusal(base: string, refused: boolean, deps: BackgroundScheduleDeps): void {
  const path = refusalPath(base);
  try {
    if (refused) {
      const write =
        deps.writeFile ??
        ((target: string, data: string) => {
          ensureDataDirSync(dataDir(base));
          writeOwnerOnlyFileSync(target, data);
        });
      write(path, `${new Date().toISOString()}\n`);
    } else if ((deps.readFile ?? defaultReadFile)(path) !== null) {
      removeFileAt(path, deps);
    }
  } catch {
    process.stderr.write(
      refused
        ? `[aka] cowork-import: could not record that launchd refused the job at ${path}\n`
        : `[aka] cowork-import: could not clear the launchd refusal recorded at ${path}; remove it by hand\n`,
    );
  }
}

/**
 * Whether launchd refused the last attempt to load the Cowork import job for
 * `base`, so the job is not running even if its plist is in place. A recorded
 * refusal is checked against launchd: when launchd now knows the job (it loaded
 * a left-over plist at a later login), the marker is cleared and this answers
 * false. A probe that cannot run leaves the refusal standing, the reverse of
 * `notLoaded`, and for the same reason: an unknown answer never claims the
 * healthy state. While a refusal is on record, every caller (a Settings render
 * among them) waits on that probe, bounded by {@link LAUNCHCTL_PROBE_TIMEOUT_MS}.
 * Never throws: any failure answers true, again the unhealthy reading.
 */
export function coworkImportRefused(base: string, deps: BackgroundScheduleDeps = {}): boolean {
  try {
    if ((deps.platform ?? process.platform) !== 'darwin') return false;
    if ((deps.readFile ?? defaultReadFile)(refusalPath(base)) === null) return false;
    const target = `${guiDomain()}/${coworkImportLabel(base)}`;
    const answer = (deps.launchctlProbe ?? defaultLaunchctlProbe)(
      ['print', target],
      LAUNCHCTL_PROBE_TIMEOUT_MS,
    );
    if (answer.status !== 0) return true;
    recordRefusal(base, false, deps);
    return false;
  } catch {
    return true;
  }
}

/**
 * Whether the Cowork import LaunchAgent for `base` is installed: its plist in
 * place, and launchd not recorded as refusing it. False off macOS, where there
 * is no job. Never throws: any failure answers false.
 */
export function coworkImportInstalled(base: string, deps: BackgroundScheduleDeps = {}): boolean {
  try {
    if ((deps.platform ?? process.platform) !== 'darwin') return false;
    if (coworkImportRefused(base, deps)) return false;
    return (deps.readFile ?? defaultReadFile)(plistPathFor(coworkImportLabel(base), deps)) !== null;
  } catch {
    return false;
  }
}

/**
 * Remove the Cowork import LaunchAgent for `base`, macOS only. Touches only this
 * job's label and plist; the sync job is left alone. Returns false when the
 * plist could not be removed or launchd refused to boot out a loaded job; true
 * otherwise, including off macOS, where there is no job.
 */
export function uninstallCoworkImport(base: string, deps: BackgroundScheduleDeps = {}): boolean {
  try {
    if ((deps.platform ?? process.platform) !== 'darwin') return true;
    const label = coworkImportLabel(base);
    const removed = unloadLaunchAgent(label, deps);
    if (removed) recordRefusal(base, false, deps);
    try {
      removeFileAt(failuresPath(label, deps), deps);
    } catch {
      // A stale count is cleared again by the next install.
    }
    return removed;
  } catch {
    return false;
  }
}
