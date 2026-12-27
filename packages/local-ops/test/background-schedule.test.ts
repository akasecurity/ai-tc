import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import type { BackgroundScheduleDeps } from '../src/background-schedule.ts';
import {
  BACKGROUND_SYNC_INTERVAL_SECONDS,
  BACKGROUND_SYNC_MAX_FAILURES,
  backgroundSyncLabel,
  backgroundSyncProgramArguments,
  installBackgroundSync,
  renderPlist,
  triggerHistorySyncRun,
  uninstallBackgroundSync,
} from '../src/background-schedule.ts';

// No real launchctl call, filesystem write, or LaunchAgents directory in this
// suite — every I/O and platform seam is injected, so it runs identically
// (and touches nothing) whether the runner is macOS, Linux or Windows.

const BASE = '/home/x';
const OTHER_BASE = '/tmp/scratch';
const DOMAIN = `gui/${String(process.getuid?.() ?? 0)}`;
const LABEL = backgroundSyncLabel(BASE);
const PLIST_PATH = `/Users/x/Library/LaunchAgents/${LABEL}.plist`;
const FAILURES_PATH = `/Users/x/Library/Application Support/com.akasecurity.aka/${LABEL}.failures`;

function harness(overrides: Partial<BackgroundScheduleDeps> = {}) {
  const files = new Map<string, string>();
  const launchctlCalls: string[][] = [];
  const mkdirCalls: string[] = [];
  const deps: BackgroundScheduleDeps = {
    platform: 'darwin',
    homeDir: () => '/Users/x',
    // Built from the arguments it is actually called with, not a hardcoded
    // constant: a stub that ignores `subcommand`/`extraArgs` cannot tell a
    // correct `base` from a wrong one, since it returns the same payload
    // either way. This is what makes the plist-content assertions below (and
    // the two-bases case) prove `base` really reaches `reinvoke`, rather than
    // merely matching a literal the harness happened to embed.
    reinvoke: (subcommand, extraArgs = []) => ({
      command: '/usr/bin/aka',
      args: [subcommand, ...extraArgs],
    }),
    readFile: (p) => files.get(p) ?? null,
    writeFile: (p, data) => {
      files.set(p, data);
    },
    mkdir: (dir) => {
      mkdirCalls.push(dir);
    },
    removeFile: (p) => {
      files.delete(p);
    },
    runLaunchctl: (args) => {
      launchctlCalls.push(args);
      return true;
    },
    // The identity, so the fake paths above are not looked up on the runner.
    realpath: (p) => p,
    ...overrides,
  };
  return { deps, files, launchctlCalls, mkdirCalls };
}

let restoreStderr: (() => void) | undefined;

/** Every line written to stderr, joined — so `toContain` is a substring test. */
function captureStderr(): { lines: () => string } {
  const written: string[] = [];
  const spy = vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
    written.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
    return true;
  });
  restoreStderr = () => {
    spy.mockRestore();
  };
  return { lines: () => written.join('') };
}

afterEach(() => {
  restoreStderr?.();
  restoreStderr = undefined;
});

describe('installBackgroundSync', () => {
  it('does nothing on a non-darwin platform', () => {
    const { deps, files, launchctlCalls } = harness({ platform: 'linux' });
    installBackgroundSync(BASE, deps);
    expect(files.size).toBe(0);
    expect(launchctlCalls).toEqual([]);
  });

  it('does nothing when the CLI cannot resolve a re-invocation (plain node, no entry)', () => {
    const { deps, files, launchctlCalls } = harness({ reinvoke: () => null });
    installBackgroundSync(BASE, deps);
    expect(files.size).toBe(0);
    expect(launchctlCalls).toEqual([]);
  });

  it('writes the plist and (re)loads it via bootout then bootstrap', () => {
    const { deps, files, launchctlCalls, mkdirCalls } = harness();
    installBackgroundSync(BASE, deps);

    expect(mkdirCalls).toEqual(['/Users/x/Library/LaunchAgents']);
    const content = files.get(PLIST_PATH);
    expect(content).toBeDefined();
    expect(content).toContain(`<string>${LABEL}</string>`);
    expect(content).toContain('<string>/usr/bin/aka</string>');
    expect(content).toContain('<string>sync-history</string>');
    expect(content).toContain('<string>--run</string>');
    expect(content).toContain('<string>--home</string>');
    expect(content).toContain(`<string>${BASE}</string>`);
    expect(content).toContain(`<integer>${String(BACKGROUND_SYNC_INTERVAL_SECONDS)}</integer>`);

    expect(launchctlCalls).toEqual([
      ['bootout', `${DOMAIN}/${LABEL}`],
      ['bootstrap', DOMAIN, PLIST_PATH],
    ]);
  });

  it('is idempotent: an already-current plist is neither rewritten nor reloaded', () => {
    const { deps, launchctlCalls } = harness();
    installBackgroundSync(BASE, deps);
    launchctlCalls.length = 0;

    let wrote = false;
    installBackgroundSync(BASE, {
      ...deps,
      writeFile: () => {
        wrote = true;
      },
    });

    expect(wrote).toBe(false);
    expect(launchctlCalls).toEqual([]);
  });

  it('names its failure counter outside LaunchAgents and the AKA home', () => {
    const { deps, files } = harness();
    installBackgroundSync(BASE, deps);
    expect(files.get(PLIST_PATH)).toContain(FAILURES_PATH);
  });

  it('clears a leftover failure count, even when the plist is unchanged', () => {
    const { deps, files } = harness();
    installBackgroundSync(BASE, deps);
    files.set(FAILURES_PATH, '2');

    installBackgroundSync(BASE, deps);

    expect(files.has(FAILURES_PATH)).toBe(false);
  });

  it('rewrites and reloads when the target has changed (the binary moved)', () => {
    const { deps, files, launchctlCalls } = harness();
    installBackgroundSync(BASE, deps);
    launchctlCalls.length = 0;

    installBackgroundSync(BASE, {
      ...deps,
      reinvoke: (subcommand, extraArgs = []) => ({
        command: '/usr/local/bin/aka',
        args: [subcommand, ...extraArgs],
      }),
    });

    expect(files.get(PLIST_PATH)).toContain('<string>/usr/local/bin/aka</string>');
    expect(launchctlCalls).toHaveLength(2);
    expect(launchctlCalls[0]?.[0]).toBe('bootout');
    expect(launchctlCalls[1]?.[0]).toBe('bootstrap');
  });

  it('reports a bootstrap failure instead of swallowing it silently', () => {
    const { deps, launchctlCalls } = harness({
      runLaunchctl: (args) => {
        launchctlCalls.push(args);
        return args[0] !== 'bootstrap';
      },
    });
    const stderr = captureStderr();

    installBackgroundSync(BASE, deps);

    expect(stderr.lines()).toContain('bootstrap failed');
    expect(stderr.lines()).toContain(LABEL);
  });

  it('returns false and removes the plist when launchd refuses the bootstrap', () => {
    const { deps, files, launchctlCalls } = harness({
      runLaunchctl: (args) => {
        launchctlCalls.push(args);
        return args[0] !== 'bootstrap';
      },
    });
    captureStderr();

    expect(installBackgroundSync(BASE, deps)).toBe(false);
    expect(files.has(PLIST_PATH)).toBe(false);
  });

  it('bootstraps again on a retry after a refused bootstrap, rather than reporting the old plist current', () => {
    let refuse = true;
    const { deps, files, launchctlCalls } = harness({
      runLaunchctl: (args) => {
        launchctlCalls.push(args);
        return !(refuse && args[0] === 'bootstrap');
      },
    });
    captureStderr();

    expect(installBackgroundSync(BASE, deps)).toBe(false);
    refuse = false;
    launchctlCalls.length = 0;

    expect(installBackgroundSync(BASE, deps)).toBe(true);
    expect(launchctlCalls).toEqual([
      ['bootout', `${DOMAIN}/${LABEL}`],
      ['bootstrap', DOMAIN, PLIST_PATH],
    ]);
    expect(files.has(PLIST_PATH)).toBe(true);
  });

  it('keeps the plist when a failed bootout leaves launchd holding the earlier job', () => {
    const { deps, files, launchctlCalls } = harness({
      runLaunchctl: (args) => {
        launchctlCalls.push(args);
        return args[0] === 'print';
      },
    });
    const stderr = captureStderr();

    expect(installBackgroundSync(BASE, deps)).toBe(true);
    expect(files.has(PLIST_PATH)).toBe(true);
    expect(launchctlCalls).toContainEqual(['print', `${DOMAIN}/${LABEL}`]);
    expect(stderr.lines()).toContain(`launchctl bootout ${DOMAIN}/${LABEL}`);
  });

  it('removes the plist when the bootout failed only because nothing was loaded', () => {
    const { deps, files, launchctlCalls } = harness({
      runLaunchctl: (args) => {
        launchctlCalls.push(args);
        return false;
      },
    });
    captureStderr();

    expect(installBackgroundSync(BASE, deps)).toBe(false);
    expect(files.has(PLIST_PATH)).toBe(false);
  });

  it('says to remove the refused plist by hand when it cannot be removed', () => {
    const { deps, files, launchctlCalls } = harness({
      runLaunchctl: (args) => {
        launchctlCalls.push(args);
        return args[0] !== 'bootstrap';
      },
      removeFile: (p) => {
        if (p === PLIST_PATH) throw new Error('EPERM');
      },
    });
    const stderr = captureStderr();

    expect(installBackgroundSync(BASE, deps)).toBe(false);
    expect(files.has(PLIST_PATH)).toBe(true);
    expect(stderr.lines()).toContain(`could not remove ${PLIST_PATH}`);
  });

  it('returns true when the job loads, and when the plist is already current', () => {
    const { deps } = harness();
    expect(installBackgroundSync(BASE, deps)).toBe(true);
    expect(installBackgroundSync(BASE, deps)).toBe(true);
  });

  it('returns true where there is nothing to schedule (another platform, no re-invocation)', () => {
    expect(installBackgroundSync(BASE, harness({ platform: 'linux' }).deps)).toBe(true);
    expect(installBackgroundSync(BASE, harness({ reinvoke: () => null }).deps)).toBe(true);
  });

  it('gives two different AKA homes their own plist and label, never colliding', () => {
    const { deps: depsA, files: filesA } = harness();
    installBackgroundSync(BASE, depsA);

    const { deps: depsB, files: filesB } = harness();
    installBackgroundSync(OTHER_BASE, depsB);

    const labelA = backgroundSyncLabel(BASE);
    const labelB = backgroundSyncLabel(OTHER_BASE);
    expect(labelA).not.toBe(labelB);

    const pathA = `/Users/x/Library/LaunchAgents/${labelA}.plist`;
    const pathB = `/Users/x/Library/LaunchAgents/${labelB}.plist`;
    expect(pathA).not.toBe(pathB);
    expect(filesA.get(pathA)).toContain(`<string>${BASE}</string>`);
    expect(filesB.get(pathB)).toContain(`<string>${OTHER_BASE}</string>`);
  });

  it('never throws even when every seam throws', () => {
    const deps: BackgroundScheduleDeps = {
      platform: 'darwin',
      homeDir: () => {
        throw new Error('boom');
      },
    };
    expect(installBackgroundSync(BASE, deps)).toBe(false);
  });
});

describe('installBackgroundSync under a per-shell node symlink', () => {
  let dir: string | undefined;
  afterEach(() => {
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
    dir = undefined;
  });

  // The layout fnm leaves behind: the shell's PATH names a per-shell
  // directory of symlinks into the real install, and that directory is
  // deleted when the shell exits.
  function fnmLayout() {
    // Resolved, so a temp dir under a symlink (macOS /var) is not resolved again below.
    dir = realpathSync(mkdtempSync(join(tmpdir(), 'aka-bg-sync-')));
    const realBin = join(dir, 'fnm', 'node-versions', 'v24.0.0', 'installation', 'bin');
    const realCli = join(dir, 'lib', 'aka', 'dist');
    const multishell = join(dir, 'fnm_multishells', '12345_1700000000', 'bin');
    for (const d of [realBin, realCli, multishell]) mkdirSync(d, { recursive: true });
    writeFileSync(join(realBin, 'node'), '');
    writeFileSync(join(realCli, 'cli.js'), '');
    symlinkSync(join(realBin, 'node'), join(multishell, 'node'));
    symlinkSync(join(realCli, 'cli.js'), join(multishell, 'aka'));
    return {
      linkedNode: join(multishell, 'node'),
      linkedCli: join(multishell, 'aka'),
      realNode: join(realBin, 'node'),
      realCli: join(realCli, 'cli.js'),
      multishell,
    };
  }

  it('names the symlink targets in the plist, never the per-shell links', () => {
    const layout = fnmLayout();
    const { deps, files } = harness({
      reinvoke: (subcommand, extraArgs = []) => ({
        command: layout.linkedNode,
        args: [layout.linkedCli, subcommand, ...extraArgs],
      }),
    });
    // The default resolver, not an injected one: this is the real realpath.
    delete deps.realpath;

    installBackgroundSync(BASE, deps);

    const content = files.get(PLIST_PATH) ?? '';
    expect(content).toContain(`<string>${layout.realNode}</string>`);
    expect(content).toContain(`<string>${layout.realCli}</string>`);
    expect(content).not.toContain(layout.multishell);
  });

  it('resolves only the executable on a single-executable build', () => {
    const layout = fnmLayout();
    const { deps, files } = harness({
      reinvoke: (subcommand, extraArgs = []) => ({
        command: layout.linkedNode,
        args: [subcommand, ...extraArgs],
      }),
    });
    delete deps.realpath;

    installBackgroundSync(BASE, deps);

    const content = files.get(PLIST_PATH) ?? '';
    expect(content).toContain(`<string>${layout.realNode}</string>`);
    expect(content).toContain('<string>sync-history</string>');
    expect(content).not.toContain(layout.multishell);
  });

  it('runs through a /bin/sh self-check', () => {
    const { deps, files } = harness();
    installBackgroundSync(BASE, deps);
    const content = files.get(PLIST_PATH) ?? '';
    expect(content).toMatch(/<array>\n {4}<string>\/bin\/sh<\/string>\n {4}<string>-c<\/string>/);
  });
});

// The self-check script, run by a real shell against a temp directory, with
// `launchctl` swapped for a recorder so nothing touches launchd.
describe.skipIf(process.platform === 'win32')('backgroundSyncProgramArguments', () => {
  let dir: string;
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  function setup() {
    dir = mkdtempSync(join(tmpdir(), 'aka-bg-check-'));
    const home = join(dir, "aka home's");
    const plist = join(dir, 'job.plist');
    // In a directory that does not exist yet, as on a first failure.
    const failures = join(dir, 'Application Support', 'job.failures');
    const bin = join(dir, 'node');
    const out = join(dir, 'ran');
    const bootout = join(dir, 'bootout');
    mkdirSync(home);
    writeFileSync(plist, 'plist');
    writeFileSync(bin, `#!/bin/sh\necho "$@" > ${JSON.stringify(out)}\n`);
    chmodSync(bin, 0o755);
    return { home, plist, failures, bin, out, bootout };
  }

  function run(argv: string[]) {
    // Replace the absolute launchctl with a recorder; everything else is the
    // script exactly as it would be written into the plist.
    const recorder = join(dir, 'launchctl');
    writeFileSync(recorder, `#!/bin/sh\necho "$@" > ${JSON.stringify(join(dir, 'bootout'))}\n`);
    chmodSync(recorder, 0o755);
    const [sh, flag, script, ...rest] = argv;
    return spawnSync(sh ?? '', [
      flag ?? '',
      (script ?? '').replace('/bin/launchctl', recorder),
      ...rest,
    ]);
  }

  /** Run the job `times` times, as launchd would on successive intervals. */
  function runTimes(times: number, argv: string[]) {
    for (let i = 0; i < times; i++) run(argv);
  }

  it('runs the command when the binary and the home exist', () => {
    const { home, plist, failures, bin, out, bootout } = setup();
    const result = run(
      backgroundSyncProgramArguments(
        LABEL,
        plist,
        failures,
        home,
        bin,
        ['sync-history', '--home', home],
        undefined,
      ),
    );
    expect(result.status).toBe(0);
    expect(existsSync(out)).toBe(true);
    expect(existsSync(plist)).toBe(true);
    expect(existsSync(failures)).toBe(false);
    expect(existsSync(bootout)).toBe(false);
  });

  it('keeps the job through fewer than the maximum failures in a row', () => {
    const { home, plist, failures, bin, out, bootout } = setup();
    rmSync(bin);
    const argv = backgroundSyncProgramArguments(LABEL, plist, failures, home, bin, [], undefined);

    run(argv);
    expect(readFileSync(failures, 'utf8').trim()).toBe('1');
    runTimes(BACKGROUND_SYNC_MAX_FAILURES - 2, argv);

    expect(readFileSync(failures, 'utf8').trim()).toBe(String(BACKGROUND_SYNC_MAX_FAILURES - 1));
    expect(existsSync(out)).toBe(false);
    expect(existsSync(plist)).toBe(true);
    expect(existsSync(bootout)).toBe(false);
  });

  it('removes its own plist and boots itself out on the last failure in a row', () => {
    const { home, plist, failures, bin, out, bootout } = setup();
    rmSync(bin);
    runTimes(
      BACKGROUND_SYNC_MAX_FAILURES,
      backgroundSyncProgramArguments(LABEL, plist, failures, home, bin, [], undefined),
    );
    expect(existsSync(out)).toBe(false);
    expect(existsSync(plist)).toBe(false);
    expect(existsSync(failures)).toBe(false);
    expect(readFileSync(bootout, 'utf8')).toContain(`/${LABEL}`);
  });

  it('starts the count again after a run that passes', () => {
    const { home, plist, failures, bin, out, bootout } = setup();
    const argv = backgroundSyncProgramArguments(LABEL, plist, failures, home, bin, [], undefined);
    rmSync(home, { recursive: true });
    runTimes(BACKGROUND_SYNC_MAX_FAILURES - 1, argv);

    // The volume comes back for one run, then goes again.
    mkdirSync(home);
    run(argv);
    expect(existsSync(out)).toBe(true);
    expect(existsSync(failures)).toBe(false);
    rmSync(home, { recursive: true });
    runTimes(BACKGROUND_SYNC_MAX_FAILURES - 1, argv);

    expect(existsSync(plist)).toBe(true);
    expect(existsSync(bootout)).toBe(false);
  });

  it('removes itself once the AKA home stays gone', () => {
    const { home, plist, failures, bin, out } = setup();
    rmSync(home, { recursive: true });
    runTimes(
      BACKGROUND_SYNC_MAX_FAILURES,
      backgroundSyncProgramArguments(LABEL, plist, failures, home, bin, [], undefined),
    );
    expect(existsSync(out)).toBe(false);
    expect(existsSync(plist)).toBe(false);
  });

  it('removes itself once the entry script stays gone', () => {
    const { home, plist, failures, bin, out } = setup();
    const entry = join(dir, 'cli.js');
    runTimes(
      BACKGROUND_SYNC_MAX_FAILURES,
      backgroundSyncProgramArguments(LABEL, plist, failures, home, bin, [entry], entry),
    );
    expect(existsSync(out)).toBe(false);
    expect(existsSync(plist)).toBe(false);
  });

  it('counts a counter file that is not a number as 0', () => {
    const { home, plist, failures, bin } = setup();
    rmSync(bin);
    mkdirSync(join(dir, 'Application Support'));
    writeFileSync(failures, '$(touch pwned)\n');
    run(backgroundSyncProgramArguments(LABEL, plist, failures, home, bin, [], undefined));
    expect(readFileSync(failures, 'utf8').trim()).toBe('1');
    expect(existsSync(plist)).toBe(true);
    expect(existsSync(join(dir, 'pwned'))).toBe(false);
  });
  it('counts a number with a leading zero as 0, rather than as octal', () => {
    const { home, plist, failures, bin } = setup();
    rmSync(bin);
    const argv = backgroundSyncProgramArguments(LABEL, plist, failures, home, bin, [], undefined);
    mkdirSync(join(dir, 'Application Support'));
    for (const stale of ['010', '08', '02']) {
      writeFileSync(failures, `${stale}\n`);
      const result = run(argv);
      expect(result.status).toBe(0);
      expect(readFileSync(failures, 'utf8').trim()).toBe('1');
    }
    expect(existsSync(plist)).toBe(true);
  });

  it('keeps the job when the failure count cannot be written', () => {
    const { home, plist, bin, bootout } = setup();
    rmSync(bin);
    // A file where the counter's directory should be, so `mkdir -p` fails.
    const blocker = join(dir, 'blocked');
    writeFileSync(blocker, '');
    const argv = backgroundSyncProgramArguments(
      LABEL,
      plist,
      join(blocker, 'job.failures'),
      home,
      bin,
      [],
      undefined,
    );
    runTimes(BACKGROUND_SYNC_MAX_FAILURES + 1, argv);
    expect(existsSync(plist)).toBe(true);
    expect(existsSync(bootout)).toBe(false);
  });
});

describe('uninstallBackgroundSync', () => {
  it('does nothing on a non-darwin platform', () => {
    const { deps, files, launchctlCalls } = harness({ platform: 'linux' });
    files.set(PLIST_PATH, 'stale');
    uninstallBackgroundSync(BASE, deps);
    expect(files.has(PLIST_PATH)).toBe(true);
    expect(launchctlCalls).toEqual([]);
  });

  it('bootouts the job and removes the plist and its failure count', () => {
    const { deps, files, launchctlCalls } = harness();
    files.set(PLIST_PATH, 'whatever was there');
    files.set(FAILURES_PATH, '2');

    uninstallBackgroundSync(BASE, deps);

    expect(files.has(PLIST_PATH)).toBe(false);
    expect(files.has(FAILURES_PATH)).toBe(false);
    expect(launchctlCalls).toEqual([['bootout', `${DOMAIN}/${LABEL}`]]);
  });

  it('targets only the base it was given, leaving a sibling home untouched', () => {
    const otherLabel = backgroundSyncLabel(OTHER_BASE);
    const otherPath = `/Users/x/Library/LaunchAgents/${otherLabel}.plist`;
    const { deps, files, launchctlCalls } = harness();
    files.set(PLIST_PATH, 'this machine, real home');
    files.set(otherPath, 'this machine, --home /tmp/scratch');

    uninstallBackgroundSync(BASE, deps);

    expect(files.has(PLIST_PATH)).toBe(false);
    expect(files.has(otherPath)).toBe(true);
    expect(launchctlCalls).toEqual([['bootout', `${DOMAIN}/${LABEL}`]]);
  });

  it('never throws even when every seam throws', () => {
    // `homeDir` does not throw until `plistPath` is built, which is AFTER the
    // bootout call — so `runLaunchctl` MUST be injected here even though this
    // case is about the throw, not about launchctl: without it, this test used
    // to run the real `launchctl bootout` against the developer's own gui
    // domain on every `pnpm test`.
    const deps: BackgroundScheduleDeps = {
      platform: 'darwin',
      homeDir: () => {
        throw new Error('boom');
      },
      runLaunchctl: () => true,
    };
    expect(() => {
      uninstallBackgroundSync(BASE, deps);
    }).not.toThrow();
  });
});

describe('renderPlist', () => {
  it('XML-escapes a hostile argument rather than splicing it in raw', () => {
    const content = renderPlist(LABEL, [
      '/usr/bin/aka',
      'sync-history',
      '--home',
      '/tmp/a & b <c> "d" \'e\'',
    ]);
    expect(content).toContain('&amp;');
    expect(content).toContain('&lt;c&gt;');
    expect(content).toContain('&quot;d&quot;');
    expect(content).toContain('&apos;e&apos;');
    expect(content).not.toContain(' & ');
  });
});

describe('backgroundSyncLabel', () => {
  it('is deterministic for the same base and distinct across bases', () => {
    expect(backgroundSyncLabel(BASE)).toBe(backgroundSyncLabel(BASE));
    expect(backgroundSyncLabel(BASE)).not.toBe(backgroundSyncLabel(OTHER_BASE));
  });
});

// Starting a pass by hand NAMES the `aka` command rather than re-invoking this
// executable, and that distinction is the whole of this function's correctness.
// Its neighbour, the scheduler, is installed BY the CLI and so may re-run its
// own entry; this one's only caller is a dashboard Server Action, which in a
// development workspace is a Next process — where re-invoking "this executable"
// spawns Next with a subcommand it has never heard of, successfully, and
// reports that a pass started. Nothing in the old tests could see that: they
// injected the argv builder, so they asserted the child got whatever the stub
// returned.
describe('triggerHistorySyncRun', () => {
  const BASE = '/Users/x/.aka';
  const PASS_ARGS = ['sync-history', '--run', '--home', BASE];

  it('spawns the aka command with the pass argv', () => {
    const spawned: { command: string; args: readonly string[] }[] = [];

    const result = triggerHistorySyncRun(BASE, {
      probeCli: () => true,
      startDetached: (command, args) => {
        spawned.push({ command, args });
      },
    });

    expect(result.started).toBe(true);
    // The CHILD's argv, and the command by name. `aka` is what a person types
    // to run the same pass, and what the scheduler's own argv was built from.
    expect(spawned).toEqual([{ command: 'aka', args: PASS_ARGS }]);
  });

  // The regression this function was rewritten for. A dashboard running under
  // Next has an entry script — it is just not the CLI's — so any check that
  // asks "is there something to re-invoke" answers yes and spawns the wrong
  // program. Asking whether `aka` exists is a question with one right answer on
  // every host.
  it('never re-invokes the running process, whatever its entry script is', () => {
    const spawned: string[] = [];
    const reinvoke = vi.fn();

    triggerHistorySyncRun(BASE, {
      reinvoke: reinvoke as unknown as NonNullable<BackgroundScheduleDeps['reinvoke']>,
      probeCli: () => true,
      startDetached: (command) => {
        spawned.push(command);
      },
    });

    expect(reinvoke).not.toHaveBeenCalled();
    expect(spawned).toEqual(['aka']);
  });

  // BEFORE the spawn, because a spawn that cannot find its command fails
  // asynchronously — long after this has returned. Reporting success there is
  // the failure this function exists to avoid.
  it('reports a machine with no aka command, and starts nothing', () => {
    const spawned: string[] = [];
    const probed: string[] = [];

    const result = triggerHistorySyncRun(BASE, {
      probeCli: (command) => {
        probed.push(command);
        return false;
      },
      startDetached: (command) => {
        spawned.push(command);
      },
    });

    expect(result).toEqual({ started: false, reason: 'no-cli-entry' });
    expect(probed).toEqual(['aka']);
    // And nothing was started: the report is not a label on a child that ran.
    expect(spawned).toEqual([]);
  });

  it('reports a spawn that throws rather than claiming it started', () => {
    const result = triggerHistorySyncRun(BASE, {
      probeCli: () => true,
      startDetached: () => {
        throw new Error('EACCES');
      },
    });
    expect(result).toEqual({ started: false, reason: 'spawn-failed' });
  });

  // Its neighbour returns early off darwin because a LaunchAgent is a macOS
  // object. A child process is not, and copying that gate would make the control
  // do nothing at all on Linux and Windows while reporting success.
  it('starts on a platform that has no LaunchAgent', () => {
    const spawned: string[] = [];
    const result = triggerHistorySyncRun(BASE, {
      platform: 'linux',
      probeCli: () => true,
      startDetached: (command) => {
        spawned.push(command);
      },
    });
    expect(result.started).toBe(true);
    expect(spawned).toEqual(['aka']);
  });
});
