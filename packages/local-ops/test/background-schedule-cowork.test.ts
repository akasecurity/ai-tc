import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join, posix } from 'node:path';

import { dataDir } from '@akasecurity/persistence';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { removeTree, removeTrees } from '../../../test/helpers/remove-tree.ts';
import type { BackgroundScheduleDeps } from '../src/background-schedule.ts';
import {
  akaCommandReinvocation,
  BACKGROUND_SYNC_MAX_FAILURES,
  backgroundSyncLabel,
  COWORK_IMPORT_INTERVAL_SECONDS,
  coworkImportInstalled,
  coworkImportLabel,
  coworkImportRefused,
  installBackgroundSync,
  installCoworkImport,
  LAUNCHCTL_PROBE_TIMEOUT_MS,
  shQuote,
  uninstallCoworkImport,
} from '../src/background-schedule.ts';

// Every launchctl call is injected. The cases that run the rendered script
// write the plist into a temp HOME and run `/bin/sh` with a stub `launchctl`
// first on PATH, so nothing here reaches the real launchd or the real
// ~/Library/LaunchAgents.

const BASE = '/home/x/.aka';
const OTHER_BASE = '/tmp/scratch';
const DOMAIN = `gui/${String(process.getuid?.() ?? 0)}`;
const LABEL = coworkImportLabel(BASE);
const PLIST_PATH = `/Users/x/Library/LaunchAgents/${LABEL}.plist`;
// The data directory is spelled with the host's separator, so on Windows this
// is not the literal `/home/x/.aka/data/...`.
const REFUSED = posix.join(dataDir(BASE), 'cowork-import-job-refused');
const FAILURES_PATH = `/Users/x/Library/Application Support/com.akasecurity.aka/${LABEL}.failures`;

function harness(overrides: Partial<BackgroundScheduleDeps> = {}) {
  const files = new Map<string, string>();
  const launchctlCalls: string[][] = [];
  const deps: BackgroundScheduleDeps = {
    platform: 'darwin',
    homeDir: () => '/Users/x',
    reinvoke: (subcommand, extraArgs = []) => ({
      command: '/opt/aka-test/bin/aka',
      args: [subcommand, ...extraArgs],
    }),
    readFile: (p) => files.get(p) ?? null,
    writeFile: (p, data) => {
      files.set(p, data);
    },
    mkdir: () => undefined,
    removeFile: (p) => {
      files.delete(p);
    },
    runLaunchctl: (args) => {
      launchctlCalls.push(args);
      return true;
    },
    // launchd answers that it does not know the job, unless a case says otherwise.
    launchctlProbe: (args) => {
      launchctlCalls.push(args);
      return { status: 113, stderr: '' };
    },
    ...overrides,
  };
  return { deps, files, launchctlCalls };
}

function unescapeXml(value: string): string {
  return value
    .replaceAll('&apos;', "'")
    .replaceAll('&quot;', '"')
    .replaceAll('&gt;', '>')
    .replaceAll('&lt;', '<')
    .replaceAll('&amp;', '&');
}

/** The ProgramArguments strings of a rendered plist, XML-unescaped. */
function programArguments(plist: string): string[] {
  const array = /<key>ProgramArguments<\/key>\s*<array>([\s\S]*?)<\/array>/.exec(plist)?.[1];
  if (array === undefined) throw new Error('no ProgramArguments in plist');
  return [...array.matchAll(/<string>([\s\S]*?)<\/string>/g)].map((m) => unescapeXml(m[1] ?? ''));
}

const tempDirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'aka-cowork-schedule-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  removeTrees(tempDirs.splice(0));
});

function writeExecutable(path: string, body: string): void {
  writeFileSync(path, `#!/bin/sh\n${body}\n`);
  chmodSync(path, 0o755);
}

interface ScriptWorld {
  home: string;
  base: string;
  stubBin: string;
  launchctlLog: string;
  akaLog: string;
  akaCommand: string;
}

/** A temp HOME, an AKA base, a stub `launchctl` and a stub `aka` that record their argv. */
function scriptWorld(baseName = 'aka home'): ScriptWorld {
  const root = tempDir();
  const home = join(root, 'home');
  const base = join(root, baseName);
  const stubBin = join(root, 'stub-bin');
  const launchctlLog = join(root, 'launchctl.log');
  const akaLog = join(root, 'aka.log');
  const akaCommand = join(root, 'tools', 'aka');
  mkdirSync(home);
  mkdirSync(base);
  mkdirSync(stubBin);
  mkdirSync(join(root, 'tools'));
  writeExecutable(join(stubBin, 'launchctl'), `printf '%s\\n' "$*" >> ${shQuote(launchctlLog)}`);
  writeExecutable(akaCommand, `for a in "$@"; do printf '%s\\n' "$a"; done >> ${shQuote(akaLog)}`);
  return { home, base, stubBin, launchctlLog, akaLog, akaCommand };
}

/** Install into the world's temp HOME with real file writes and an injected launchctl. */
function installInto(
  world: ScriptWorld,
  reinvoke?: BackgroundScheduleDeps['reinvoke'],
): { plistPath: string; script: string } {
  installCoworkImport(world.base, {
    platform: 'darwin',
    homeDir: () => world.home,
    reinvoke:
      reinvoke ??
      ((subcommand, extraArgs = []) => ({
        command: world.akaCommand,
        args: [subcommand, ...extraArgs],
      })),
    runLaunchctl: () => true,
  });
  const plistPath = join(
    world.home,
    'Library',
    'LaunchAgents',
    `${coworkImportLabel(world.base)}.plist`,
  );
  const args = programArguments(readFileSync(plistPath, 'utf8'));
  expect(args.slice(0, 2)).toEqual(['/bin/sh', '-c']);
  expect(args).toHaveLength(3);
  return { plistPath, script: args[2] ?? '' };
}

function runScript(world: ScriptWorld, script: string): number | null {
  const result = spawnSync('/bin/sh', ['-c', script], {
    env: { PATH: [world.stubBin, '/usr/bin', '/bin'].join(delimiter) },
    encoding: 'utf8',
  });
  return result.status;
}

/** Where the job installed into `world` counts its failed self-checks. */
function failuresIn(world: ScriptWorld): string {
  return join(
    world.home,
    'Library',
    'Application Support',
    'com.akasecurity.aka',
    `${coworkImportLabel(world.base)}.failures`,
  );
}

/**
 * Run the script until it removes the job: every run before the last keeps the
 * plist and counts the failure, and the last removes the plist and the counter.
 */
function runUntilRemoved(world: ScriptWorld, plistPath: string, script: string): void {
  for (let run = 1; run < BACKGROUND_SYNC_MAX_FAILURES; run += 1) {
    expect(runScript(world, script)).toBe(0);
    expect(existsSync(plistPath)).toBe(true);
    expect(readFileSync(failuresIn(world), 'utf8').trim()).toBe(String(run));
    expect(readLog(world.launchctlLog)).toEqual([]);
  }
  runScript(world, script);
  expect(existsSync(plistPath)).toBe(false);
  expect(existsSync(failuresIn(world))).toBe(false);
}

function readLog(path: string): string[] {
  return existsSync(path) ? readFileSync(path, 'utf8').split('\n').filter(Boolean) : [];
}

describe('coworkImportLabel', () => {
  it('is distinct from the sync job label for the same base, and distinct per base', () => {
    expect(coworkImportLabel(BASE)).not.toBe(backgroundSyncLabel(BASE));
    expect(coworkImportLabel(BASE)).not.toBe(coworkImportLabel(OTHER_BASE));
    expect(coworkImportLabel(BASE)).toBe(coworkImportLabel(BASE));
  });

  it('uses the same per-base hash suffix as the sync job', () => {
    expect(coworkImportLabel(BASE)).toMatch(/^com\.akasecurity\.aka\.cowork-import\.[0-9a-f]{12}$/);
    const suffix = (label: string) => label.slice(label.lastIndexOf('.') + 1);
    expect(suffix(coworkImportLabel(BASE))).toBe(suffix(backgroundSyncLabel(BASE)));
  });
});

describe('installCoworkImport', () => {
  it('writes a plist that runs every 30 minutes, not at load, under /bin/sh -c', () => {
    const { deps, files } = harness();
    installCoworkImport(BASE, deps);

    const content = files.get(PLIST_PATH);
    expect(content).toBeDefined();
    expect(COWORK_IMPORT_INTERVAL_SECONDS).toBe(1800);
    expect(content).toContain(`<string>${LABEL}</string>`);
    expect(content).toMatch(/<key>StartInterval<\/key>\s*<integer>1800<\/integer>/);
    expect(content).toMatch(/<key>RunAtLoad<\/key>\s*<false\/>/);
    const args = programArguments(content ?? '');
    expect(args.slice(0, 2)).toEqual(['/bin/sh', '-c']);
    expect(args[2]).toContain(
      `exec '/opt/aka-test/bin/aka' 'cowork' 'import' '--scheduled' '--home' '${BASE}'`,
    );
  });

  it('loads the job via bootout then bootstrap', () => {
    const { deps, launchctlCalls } = harness();
    installCoworkImport(BASE, deps);
    expect(launchctlCalls).toEqual([
      ['bootout', `${DOMAIN}/${LABEL}`],
      ['bootstrap', DOMAIN, PLIST_PATH],
    ]);
  });

  it('is idempotent: an already-current plist is neither rewritten nor reloaded', () => {
    const { deps, launchctlCalls } = harness();
    installCoworkImport(BASE, deps);
    launchctlCalls.length = 0;
    let wrote = false;
    installCoworkImport(BASE, {
      ...deps,
      writeFile: () => {
        wrote = true;
      },
    });
    expect(wrote).toBe(false);
    expect(launchctlCalls).toEqual([]);
  });

  it('reports success for an installed or already-current job', () => {
    const { deps } = harness();
    expect(installCoworkImport(BASE, deps)).toBe(true);
    expect(installCoworkImport(BASE, deps)).toBe(true);
  });

  it('reports a job launchd refused to load, and leaves no plist to look installed', () => {
    const { deps, files, launchctlCalls } = harness({
      runLaunchctl: (args) => {
        launchctlCalls.push(args);
        return args[0] !== 'bootstrap';
      },
    });
    expect(installCoworkImport(BASE, deps)).toBe(false);
    expect(files.has(PLIST_PATH)).toBe(false);
    expect(launchctlCalls.map((call) => call[0])).toContain('bootstrap');
  });

  it('reports a refused plist it could not remove, rather than swallowing it', () => {
    const lines: string[] = [];
    const spy = vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
      lines.push(String(chunk));
      return true;
    });
    try {
      const { deps } = harness({
        runLaunchctl: (args) => args[0] !== 'bootstrap',
        removeFile: () => {
          throw new Error('read-only');
        },
      });
      expect(installCoworkImport(BASE, deps)).toBe(false);
    } finally {
      spy.mockRestore();
    }
    const out = lines.join('');
    expect(out).toContain('could not remove');
    expect(out).toContain(PLIST_PATH);
  });

  describe('a refusal whose plist could not be removed', () => {
    function refusedOnce() {
      let refuse = true;
      let removable = false;
      const h = harness({
        runLaunchctl: (args) => {
          h.launchctlCalls.push(args);
          return !(refuse && args[0] === 'bootstrap');
        },
      });
      const remove = h.deps.removeFile;
      h.deps.removeFile = (path) => {
        if (path === PLIST_PATH && !removable) throw new Error('read-only');
        remove?.(path);
      };
      vi.spyOn(process.stderr, 'write').mockReturnValue(true);
      expect(installCoworkImport(BASE, h.deps)).toBe(false);
      return {
        ...h,
        accept: () => {
          refuse = false;
        },
        allowRemoval: () => {
          removable = true;
        },
      };
    }

    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('is cleared once launchd knows the job, as after a later login loads the plist', () => {
      const { deps, files } = refusedOnce();
      deps.launchctlProbe = () => ({ status: 0, stderr: '' });
      expect(coworkImportRefused(BASE, deps)).toBe(false);
      expect(coworkImportInstalled(BASE, deps)).toBe(true);
      expect(files.has(REFUSED)).toBe(false);
    });

    it('reports a recorded refusal it could not clear', () => {
      const { deps, files } = refusedOnce();
      deps.launchctlProbe = () => ({ status: 0, stderr: '' });
      deps.removeFile = (path) => {
        if (path === REFUSED) throw new Error('read-only data dir');
      };
      const write = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
      expect(coworkImportRefused(BASE, deps)).toBe(false);
      expect(files.has(REFUSED)).toBe(true);
      expect(write.mock.calls.map((c) => String(c[0])).join('')).toContain(
        'could not clear the launchd refusal',
      );
    });

    it.each([
      ['does not know the job', 113],
      ['could not be asked', null],
    ])('stands while launchd %s', (_name, status) => {
      const { deps, files } = refusedOnce();
      deps.launchctlProbe = () => ({ status, stderr: '' });
      expect(coworkImportRefused(BASE, deps)).toBe(true);
      expect(files.has(REFUSED)).toBe(true);
    });

    it('reports a refusal it could not record', () => {
      const h = harness({
        runLaunchctl: (args) => args[0] !== 'bootstrap',
        writeFile: (p, data) => {
          if (p === REFUSED) throw new Error('read-only data dir');
          h.files.set(p, data);
        },
      });
      const write = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
      expect(installCoworkImport(BASE, h.deps)).toBe(false);
      expect(write.mock.calls.map((c) => String(c[0])).join('')).toContain(
        'could not record that launchd refused the job',
      );
    });

    it('is recorded, so the job reads as not installed and as refused', () => {
      const { deps, files } = refusedOnce();
      expect(files.has(PLIST_PATH)).toBe(true);
      expect(files.has(REFUSED)).toBe(true);
      expect(coworkImportInstalled(BASE, deps)).toBe(false);
      expect(coworkImportRefused(BASE, deps)).toBe(true);
    });

    it('makes the next install load the unchanged plist again, not skip it as current', () => {
      const { deps, files, launchctlCalls, accept } = refusedOnce();
      accept();
      launchctlCalls.length = 0;
      expect(installCoworkImport(BASE, deps)).toBe(true);
      expect(launchctlCalls.map((call) => call[0])).toEqual(['print', 'bootout', 'bootstrap']);
      expect(files.has(REFUSED)).toBe(false);
      expect(coworkImportInstalled(BASE, deps)).toBe(true);
      expect(coworkImportRefused(BASE, deps)).toBe(false);
    });

    it('reports the next install refused again as failed', () => {
      const { deps, files } = refusedOnce();
      expect(installCoworkImport(BASE, deps)).toBe(false);
      expect(files.has(REFUSED)).toBe(true);
    });

    it('is cleared by an uninstall', () => {
      const { deps, files, allowRemoval } = refusedOnce();
      allowRemoval();
      expect(uninstallCoworkImport(BASE, deps)).toBe(true);
      expect(files.has(REFUSED)).toBe(false);
    });
  });

  // Real files under a temp HOME and base whose data directory does not exist
  // yet; only launchctl and the plist removal are injected. Nothing here needs
  // a POSIX host: the refusal marker goes through the same owner-only write on
  // every platform.
  it('records a refusal under a base whose data directory does not exist yet', () => {
    const root = mkdtempSync(join(tmpdir(), 'aka-cowork-refused-'));
    tempDirs.push(root);
    const base = join(root, '.aka');
    const calls: string[][] = [];
    let refuse = true;
    const deps: BackgroundScheduleDeps = {
      platform: 'darwin',
      homeDir: () => join(root, 'home'),
      reinvoke: (subcommand, extraArgs = []) => ({
        command: '/opt/aka-test/bin/aka',
        args: [subcommand, ...extraArgs],
      }),
      removeFile: (p) => {
        if (p.endsWith('.plist')) throw new Error('read-only LaunchAgents');
        rmSync(p, { force: true });
      },
      runLaunchctl: (args) => {
        calls.push(args);
        return !(refuse && args[0] === 'bootstrap');
      },
      launchctlProbe: () => ({ status: 113, stderr: '' }),
    };
    expect(installCoworkImport(base, deps)).toBe(false);
    expect(coworkImportRefused(base, deps)).toBe(true);
    expect(coworkImportInstalled(base, deps)).toBe(false);
    refuse = false;
    calls.length = 0;
    expect(installCoworkImport(base, deps)).toBe(true);
    expect(calls.map((c) => c[0])).toContain('bootstrap');
    expect(coworkImportRefused(base, deps)).toBe(false);
  });

  it('starts the job with a clean failure count', () => {
    const { deps, files } = harness();
    files.set(FAILURES_PATH, '2\n');
    expect(installCoworkImport(BASE, deps)).toBe(true);
    expect(files.has(FAILURES_PATH)).toBe(false);
    expect(programArguments(files.get(PLIST_PATH) ?? '')[2]).toContain(shQuote(FAILURES_PATH));
  });

  it('still installs the job when the failure count cannot be cleared', () => {
    const { deps, files, launchctlCalls } = harness({
      removeFile: (p) => {
        if (p === FAILURES_PATH) throw new Error('read-only Application Support');
        files.delete(p);
      },
    });
    expect(installCoworkImport(BASE, deps)).toBe(true);
    expect(files.has(PLIST_PATH)).toBe(true);
    expect(launchctlCalls.map((call) => call[0])).toContain('bootstrap');
  });

  it('keeps the plist and records no refusal when launchd still holds an earlier job', () => {
    const { deps, files, launchctlCalls } = harness({
      runLaunchctl: (args) => {
        launchctlCalls.push(args);
        return args[0] === 'print';
      },
    });
    const written: string[] = [];
    const stderr = vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
      written.push(String(chunk));
      return true;
    });
    try {
      expect(installCoworkImport(BASE, deps)).toBe(true);
    } finally {
      stderr.mockRestore();
    }
    expect(launchctlCalls.map((call) => call[0])).toEqual(['bootout', 'bootstrap', 'print']);
    expect(files.has(PLIST_PATH)).toBe(true);
    expect(coworkImportRefused(BASE, deps)).toBe(false);
    expect(coworkImportInstalled(BASE, deps)).toBe(true);
    expect(written.join('')).toContain(
      `[aka] cowork-import: launchd still holds an earlier ${LABEL}`,
    );
  });

  it('treats a refused bootstrap as refused when the bootout succeeded', () => {
    const { deps, files, launchctlCalls } = harness({
      runLaunchctl: (args) => {
        launchctlCalls.push(args);
        return args[0] !== 'bootstrap';
      },
    });
    expect(installCoworkImport(BASE, deps)).toBe(false);
    expect(launchctlCalls.map((call) => call[0])).toEqual(['bootout', 'bootstrap']);
    expect(files.has(PLIST_PATH)).toBe(false);
  });

  it('records no refusal for an install launchd accepted', () => {
    const { deps, files } = harness();
    expect(installCoworkImport(BASE, deps)).toBe(true);
    expect(coworkImportRefused(BASE, deps)).toBe(false);
    expect([...files.keys()]).toEqual([PLIST_PATH]);
  });

  it('retries the load after launchd refused it once', () => {
    let refuse = true;
    const { deps, launchctlCalls } = harness({
      runLaunchctl: (args) => {
        launchctlCalls.push(args);
        return !(refuse && args[0] === 'bootstrap');
      },
    });
    expect(installCoworkImport(BASE, deps)).toBe(false);
    refuse = false;
    launchctlCalls.length = 0;
    expect(installCoworkImport(BASE, deps)).toBe(true);
    expect(launchctlCalls.map((call) => call[0])).toEqual(['print', 'bootout', 'bootstrap']);
  });

  // Control characters, built from their codes: a newline, a tab, a bell, DEL.
  it.each([10, 9, 7, 127])('refuses a base holding control character %i', (code) => {
    const { deps, files, launchctlCalls } = harness();
    const base = `/home/x/.aka${String.fromCharCode(code)}evil`;
    expect(installCoworkImport(base, deps)).toBe(false);
    expect(files.size).toBe(0);
    expect(launchctlCalls).toEqual([]);
  });

  it('refuses a command path holding a control character', () => {
    const { deps, files, launchctlCalls } = harness({
      reinvoke: (subcommand, extraArgs = []) => ({
        command: `/opt/aka${String.fromCharCode(10)}bin/aka`,
        args: [subcommand, ...extraArgs],
      }),
    });
    expect(installCoworkImport(BASE, deps)).toBe(false);
    expect(files.size).toBe(0);
    expect(launchctlCalls).toEqual([]);
  });

  it('does nothing when the CLI cannot resolve a re-invocation', () => {
    const { deps, files, launchctlCalls } = harness({ reinvoke: () => null });
    installCoworkImport(BASE, deps);
    expect(files.size).toBe(0);
    expect(launchctlCalls).toEqual([]);
  });

  it.each(['linux', 'win32'] as const)('does nothing on %s', (platform) => {
    const { deps, files, launchctlCalls } = harness({ platform });
    installCoworkImport(BASE, deps);
    expect(files.size).toBe(0);
    expect(launchctlCalls).toEqual([]);
  });

  it('never throws even when every seam throws', () => {
    expect(() => {
      installCoworkImport(BASE, {
        platform: 'darwin',
        homeDir: () => {
          throw new Error('boom');
        },
        runLaunchctl: () => true,
      });
    }).not.toThrow();
  });

  it('renders a command under a per-shell symlinked directory as its real target', () => {
    const root = tempDir();
    const realBin = join(root, 'node-versions', 'v24', 'bin');
    mkdirSync(realBin, { recursive: true });
    writeExecutable(join(realBin, 'node'), 'exit 0');
    writeFileSync(join(realBin, 'cli.js'), '');
    const shellBin = join(root, 'fnm_multishells', '12345_1700000000000');
    mkdirSync(shellBin, { recursive: true });
    symlinkSync(realBin, join(shellBin, 'bin'));

    const { deps, files } = harness({
      reinvoke: (subcommand, extraArgs = []) => ({
        command: join(shellBin, 'bin', 'node'),
        args: [join(shellBin, 'bin', 'cli.js'), subcommand, ...extraArgs],
      }),
    });
    installCoworkImport(BASE, deps);

    const script = programArguments(files.get(PLIST_PATH) ?? '')[2] ?? '';
    const realNode = realpathSync(join(realBin, 'node'));
    const realEntry = realpathSync(join(realBin, 'cli.js'));
    expect(script).toContain(`exec ${shQuote(realNode)} ${shQuote(realEntry)} 'cowork'`);
    expect(script).not.toContain('fnm_multishells');
  });

  it('keeps a command path it cannot resolve as given', () => {
    const { deps, files } = harness();
    installCoworkImport(BASE, deps);
    expect(programArguments(files.get(PLIST_PATH) ?? '')[2]).toContain("'/opt/aka-test/bin/aka'");
  });
});

describe('a launchctl probe', () => {
  it('is bounded the same short time on the uninstall and the refusal paths', () => {
    expect(LAUNCHCTL_PROBE_TIMEOUT_MS).toBe(2_000);
    const bounds: number[] = [];
    const { deps, files } = harness({
      runLaunchctl: () => false,
      launchctlProbe: (_args, timeoutMs) => {
        bounds.push(timeoutMs);
        return { status: 5, stderr: '' };
      },
    });
    uninstallCoworkImport(BASE, deps);
    files.set(REFUSED, 'x');
    coworkImportRefused(BASE, deps);
    expect(bounds).toEqual([2_000, 2_000]);
  });
});

describe('coworkImportRefused and coworkImportInstalled', () => {
  function throwing(): never {
    throw new Error('boom');
  }

  it('answer refused, never throw, when the probe throws', () => {
    const { deps, files } = harness({ launchctlProbe: throwing });
    files.set(REFUSED, 'x');
    files.set(PLIST_PATH, 'plist');
    expect(coworkImportRefused(BASE, deps)).toBe(true);
    expect(coworkImportInstalled(BASE, deps)).toBe(false);
  });

  it('answer refused and not installed, never throw, when reading a file throws', () => {
    const { deps } = harness({ readFile: throwing });
    expect(coworkImportRefused(BASE, deps)).toBe(true);
    expect(coworkImportInstalled(BASE, deps)).toBe(false);
  });

  it('answer not installed when only the plist read throws', () => {
    const { deps, files } = harness();
    deps.readFile = (p) => {
      if (p === PLIST_PATH) throw new Error('boom');
      return files.get(p) ?? null;
    };
    expect(coworkImportInstalled(BASE, deps)).toBe(false);
  });
});

describe('the rendered self-check script', () => {
  it('plist command removes itself when the home is gone', (ctx) => {
    if (process.platform === 'win32') ctx.skip('a LaunchAgent script needs a POSIX /bin/sh');
    const world = scriptWorld();
    const { plistPath, script } = installInto(world);
    expect(existsSync(plistPath)).toBe(true);
    removeTree(world.base);

    runUntilRemoved(world, plistPath, script);

    expect(readLog(world.launchctlLog)).toEqual([
      `bootout ${DOMAIN}/${coworkImportLabel(world.base)}`,
    ]);
    expect(readLog(world.akaLog)).toEqual([]);
  });

  it('removes itself when the command is no longer executable', (ctx) => {
    if (process.platform === 'win32') ctx.skip('a LaunchAgent script needs a POSIX /bin/sh');
    const world = scriptWorld();
    const { plistPath, script } = installInto(world);
    rmSync(world.akaCommand);

    runUntilRemoved(world, plistPath, script);

    expect(readLog(world.launchctlLog)).toEqual([
      `bootout ${DOMAIN}/${coworkImportLabel(world.base)}`,
    ]);
  });

  it('removes itself when the plain-node entry script is gone', (ctx) => {
    if (process.platform === 'win32') ctx.skip('a LaunchAgent script needs a POSIX /bin/sh');
    const world = scriptWorld();
    const entry = join(world.home, 'cli.js');
    writeFileSync(entry, '');
    const { plistPath, script } = installInto(world, (subcommand, extraArgs = []) => ({
      command: world.akaCommand,
      args: [entry, subcommand, ...extraArgs],
    }));
    rmSync(entry);

    runUntilRemoved(world, plistPath, script);

    expect(readLog(world.launchctlLog)).toHaveLength(1);
    expect(readLog(world.akaLog)).toEqual([]);
  });

  it('keeps the job through a home that is back before the maximum, and clears the count', (ctx) => {
    if (process.platform === 'win32') ctx.skip('a LaunchAgent script needs a POSIX /bin/sh');
    const world = scriptWorld();
    const { plistPath, script } = installInto(world);
    const hidden = `${world.base}-unmounted`;
    renameSync(world.base, hidden);
    for (let run = 1; run < BACKGROUND_SYNC_MAX_FAILURES; run += 1) runScript(world, script);
    expect(readFileSync(failuresIn(world), 'utf8').trim()).toBe(
      String(BACKGROUND_SYNC_MAX_FAILURES - 1),
    );
    renameSync(hidden, world.base);

    expect(runScript(world, script)).toBe(0);

    expect(existsSync(plistPath)).toBe(true);
    expect(existsSync(failuresIn(world))).toBe(false);
    expect(readLog(world.launchctlLog)).toEqual([]);
    expect(readLog(world.akaLog)).toContain('--scheduled');
  });

  it('runs the scheduled import when the home and command are present, quoting a hostile base', (ctx) => {
    if (process.platform === 'win32') ctx.skip('a LaunchAgent script needs a POSIX /bin/sh');
    const world = scriptWorld(`it's a $HOME "home" ;rm`);
    const { plistPath, script } = installInto(world);

    expect(runScript(world, script)).toBe(0);

    expect(readLog(world.akaLog)).toEqual([
      'cowork',
      'import',
      '--scheduled',
      '--home',
      world.base,
    ]);
    expect(readLog(world.launchctlLog)).toEqual([]);
    expect(existsSync(plistPath)).toBe(true);
  });
});

describe('shQuote', () => {
  it('wraps in single quotes and closes, escapes and reopens around an embedded quote', () => {
    expect(shQuote('plain')).toBe("'plain'");
    expect(shQuote("it's")).toBe("'it'\\''s'");
  });

  it.for([`/tmp/it's here`, '/tmp/$HOME and `id`', `a'b'' "c" \\ $(x) *`, ''])(
    'round-trips %j through /bin/sh',
    (value, ctx) => {
      if (process.platform === 'win32') ctx.skip('needs a POSIX /bin/sh');
      const out = spawnSync('/bin/sh', ['-c', `printf '%s' ${shQuote(value)}`], {
        encoding: 'utf8',
      });
      expect(out.stdout).toBe(value);
    },
  );
});

describe('uninstallCoworkImport', () => {
  it('boots out the job and removes its plist, leaving the sync job plist untouched', () => {
    const { deps, files, launchctlCalls } = harness();
    installBackgroundSync(BASE, deps);
    installCoworkImport(BASE, deps);
    const syncPath = `/Users/x/Library/LaunchAgents/${backgroundSyncLabel(BASE)}.plist`;
    const syncContent = files.get(syncPath);
    expect(syncContent).toBeDefined();
    expect(files.has(PLIST_PATH)).toBe(true);
    launchctlCalls.length = 0;

    uninstallCoworkImport(BASE, deps);

    expect(files.has(PLIST_PATH)).toBe(false);
    expect(files.get(syncPath)).toBe(syncContent);
    expect(launchctlCalls).toEqual([['bootout', `${DOMAIN}/${LABEL}`]]);
  });

  it('removes the plist before booting the job out, since the job may be the caller', () => {
    const events: string[] = [];
    const { deps } = harness();
    installCoworkImport(BASE, deps);
    uninstallCoworkImport(BASE, {
      ...deps,
      removeFile: (p) => {
        events.push(`rm ${p}`);
      },
      runLaunchctl: (args) => {
        events.push(args.join(' '));
        return true;
      },
    });
    expect(events).toEqual([
      `rm ${PLIST_PATH}`,
      `bootout ${DOMAIN}/${LABEL}`,
      `rm ${FAILURES_PATH}`,
    ]);
  });

  it('removes the failure count, and still reports success when it cannot', () => {
    const { deps, files } = harness();
    installCoworkImport(BASE, deps);
    files.set(FAILURES_PATH, '2\n');
    expect(uninstallCoworkImport(BASE, deps)).toBe(true);
    expect(files.has(FAILURES_PATH)).toBe(false);

    installCoworkImport(BASE, deps);
    deps.removeFile = (p) => {
      if (p === FAILURES_PATH) throw new Error('read-only');
      files.delete(p);
    };
    expect(uninstallCoworkImport(BASE, deps)).toBe(true);
    expect(files.has(PLIST_PATH)).toBe(false);
  });

  it('still boots the job out when the plist cannot be removed', () => {
    const { deps, launchctlCalls } = harness({
      removeFile: () => {
        throw new Error('read-only');
      },
    });
    expect(uninstallCoworkImport(BASE, deps)).toBe(false);
    expect(launchctlCalls).toEqual([['bootout', `${DOMAIN}/${LABEL}`]]);
  });

  it('reports a removal that succeeded, and true off macOS where there is no job', () => {
    const { deps } = harness();
    installCoworkImport(BASE, deps);
    expect(uninstallCoworkImport(BASE, deps)).toBe(true);
    expect(uninstallCoworkImport(BASE, { ...deps, platform: 'linux' })).toBe(true);
  });

  it('reports a bootout launchd refused while the job is still loaded', () => {
    const { deps, files, launchctlCalls } = harness();
    installCoworkImport(BASE, deps);
    launchctlCalls.length = 0;
    deps.runLaunchctl = (args) => {
      launchctlCalls.push(args);
      return args[0] !== 'bootout';
    };
    deps.launchctlProbe = (args) => {
      launchctlCalls.push(args);
      return { status: 0, stderr: '' };
    };
    expect(uninstallCoworkImport(BASE, deps)).toBe(false);
    expect(files.has(PLIST_PATH)).toBe(false);
    expect(launchctlCalls).toEqual([
      ['bootout', `${DOMAIN}/${LABEL}`],
      ['print', `${DOMAIN}/${LABEL}`],
    ]);
  });

  it('reports success when the bootout fails because nothing was loaded', () => {
    const { deps, launchctlCalls } = harness({
      runLaunchctl: (args) => {
        launchctlCalls.push(args);
        return false;
      },
    });
    expect(uninstallCoworkImport(BASE, deps)).toBe(true);
    expect(launchctlCalls.map((call) => call[0])).toEqual(['bootout', 'print']);
  });

  it.each([
    ['launchctl could not run', null],
    ['launchctl gave another error', 5],
  ] as const)('reports a refused bootout as not removed when %s', (_name, status) => {
    const { deps } = harness({
      runLaunchctl: () => false,
      launchctlProbe: () => ({ status, stderr: '' }),
    });
    expect(uninstallCoworkImport(BASE, deps)).toBe(false);
  });

  // What launchctl printed on a macOS host for a label launchd does not know:
  // bootout exits 3 ("Boot-out failed: 3: No such process"), and print exits 113
  // ("Bad request." then 'Could not find service "<label>" in domain for user
  // gui: <uid>'). The codes are written out here, not read from the module.
  it('reports a clean removal of a job launchd had already unloaded', () => {
    const exits: Record<string, number> = { bootout: 3, print: 113 };
    const { deps, files } = harness({
      runLaunchctl: (args) => exits[args[0] ?? ''] === 0,
      launchctlProbe: (args) => ({
        status: exits[args[0] ?? ''] ?? null,
        stderr: `Bad request.\nCould not find service "${LABEL}" in domain for user gui: 501\n`,
      }),
    });
    files.set(PLIST_PATH, 'stale');
    expect(uninstallCoworkImport(BASE, deps)).toBe(true);
    expect(files.has(PLIST_PATH)).toBe(false);
  });

  it("counts launchd's could-not-find-service answer as not loaded under another status", () => {
    const { deps } = harness({
      runLaunchctl: () => false,
      launchctlProbe: () => ({
        status: 1,
        stderr: `Could not find service "${LABEL}" in domain for user gui: 501`,
      }),
    });
    expect(uninstallCoworkImport(BASE, deps)).toBe(true);
  });

  it('reports a plist it could not remove even when the bootout succeeded', () => {
    const { deps } = harness({
      removeFile: () => {
        throw new Error('read-only');
      },
    });
    expect(uninstallCoworkImport(BASE, deps)).toBe(false);
  });

  it.each(['linux', 'win32'] as const)('does nothing on %s', (platform) => {
    const { deps, files, launchctlCalls } = harness({ platform });
    files.set(PLIST_PATH, 'stale');
    uninstallCoworkImport(BASE, deps);
    expect(files.has(PLIST_PATH)).toBe(true);
    expect(launchctlCalls).toEqual([]);
  });

  it('never throws even when every seam throws', () => {
    expect(() => {
      uninstallCoworkImport(BASE, {
        platform: 'darwin',
        homeDir: () => {
          throw new Error('boom');
        },
        runLaunchctl: () => true,
      });
    }).not.toThrow();
  });
});

describe('akaCommandReinvocation', () => {
  const dirs: string[] = [];
  afterEach(() => {
    removeTrees(dirs.splice(0));
  });
  function tempDir(): string {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'aka-cowork-cmd-')));
    dirs.push(dir);
    return dir;
  }

  it('is undefined when no aka command resolves', () => {
    expect(akaCommandReinvocation({ locateCli: () => undefined })).toBeUndefined();
  });

  it("runs a resolved binary by its real path, never this process's entry script", () => {
    const dir = tempDir();
    const real = join(dir, 'aka-real');
    writeFileSync(real, 'BINARY');
    chmodSync(real, 0o755);
    const link = join(dir, 'aka');
    symlinkSync(real, link);
    const reinvoke = akaCommandReinvocation({ locateCli: () => link });
    const argv = reinvoke?.('cowork', ['import', '--scheduled']);
    expect(argv).toEqual({ command: real, args: ['cowork', 'import', '--scheduled'] });
    expect(argv?.args).not.toContain(process.argv[1]);
  });

  it('runs a resolved script under this node, as the plain-node shape', () => {
    const dir = tempDir();
    const script = join(dir, 'aka.js');
    writeFileSync(script, '#!/usr/bin/env node\n');
    chmodSync(script, 0o755);
    const reinvoke = akaCommandReinvocation({ locateCli: () => script });
    expect(reinvoke?.('cowork', ['import'])).toEqual({
      command: process.execPath,
      args: [script, 'cowork', 'import'],
    });
  });

  it('feeds installCoworkImport a job that runs the resolved command', () => {
    const dir = tempDir();
    const real = join(dir, 'aka');
    writeFileSync(real, 'BINARY');
    chmodSync(real, 0o755);
    const reinvoke = akaCommandReinvocation({ locateCli: () => real });
    if (reinvoke === undefined) throw new Error('aka did not resolve');
    const { deps, files } = harness({ reinvoke });
    expect(installCoworkImport(BASE, deps)).toBe(true);
    const script = programArguments(files.get(PLIST_PATH) ?? '')[2] ?? '';
    expect(script).toContain(`exec ${shQuote(real)} 'cowork' 'import' '--scheduled'`);
    expect(script).not.toContain(shQuote(process.argv[1] ?? ''));
  });
});
