// The link the hook server keeps from ~/.aka/run to the native client shipped for
// this platform, in a real temp directory.
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readlinkSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../../../test/helpers/remove-tree.ts';
import {
  linkNativeClient,
  nativeClientTarget,
  removeNativeClientLink,
} from '../../../src/hooks/hook-server/native-link.ts';

const describeUnix = process.platform === 'win32' ? describe.skip : describe;

describe('the native client target', () => {
  it('is the binary for the platform and architecture under scripts/native', () => {
    expect(nativeClientTarget(join('/', 's'), 'darwin', 'arm64')).toBe(
      join('/', 's', 'native', 'darwin-arm64', 'hook-client'),
    );
    expect(nativeClientTarget(join('/', 's'), 'linux', 'x64')).toBe(
      join('/', 's', 'native', 'linux-x64', 'hook-client'),
    );
  });
});

describeUnix('the native client link', () => {
  const roots: string[] = [];
  afterEach(() => {
    for (const root of roots.splice(0)) removeTree(root);
  });

  // `cannot-run` has its execute bits set but is no program the system can start
  // (as a truncated or wrong-architecture binary is not); `fails` starts and
  // exits non-zero when run with no arguments.
  function layout(binary: 'executable' | 'not-executable' | 'cannot-run' | 'fails' | 'none'): {
    scriptsDir: string;
    run: string;
    link: string;
    target: string;
  } {
    const root = mkdtempSync(join(tmpdir(), 'aka-nl-'));
    roots.push(root);
    const scriptsDir = join(root, 'scripts');
    const run = join(root, 'run');
    mkdirSync(run, { recursive: true });
    const target = nativeClientTarget(scriptsDir, 'linux', 'x64');
    if (binary !== 'none') {
      mkdirSync(join(scriptsDir, 'native', 'linux-x64'), { recursive: true });
      const body =
        binary === 'cannot-run'
          ? Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x00, 0x01, 0x02])
          : binary === 'fails'
            ? '#!/bin/sh\nexit 1\n'
            : '#!/bin/sh\n';
      writeFileSync(target, body, { mode: binary === 'not-executable' ? 0o644 : 0o755 });
    }
    return { scriptsDir, run, link: join(run, 'hook-client-1.0.0'), target };
  }

  it('links the shipped binary and leaves no temporary file behind', () => {
    const { scriptsDir, run, link, target } = layout('executable');
    expect(linkNativeClient({ link, scriptsDir, platform: 'linux', arch: 'x64' })).toBe('linked');
    expect(readlinkSync(link)).toBe(target);
    expect(readdirSync(run)).toEqual(['hook-client-1.0.0']);
  });

  it('replaces a link to somewhere else', () => {
    const { scriptsDir, link, target } = layout('executable');
    symlinkSync(join(scriptsDir, 'old'), link);
    linkNativeClient({ link, scriptsDir, platform: 'linux', arch: 'x64' });
    expect(readlinkSync(link)).toBe(target);
  });

  it.each(['none', 'not-executable', 'cannot-run', 'fails'] as const)(
    'links nothing and removes an old link when the binary is %s',
    (binary) => {
      const { scriptsDir, link } = layout(binary);
      symlinkSync(join(scriptsDir, 'old'), link);
      expect(linkNativeClient({ link, scriptsDir, platform: 'linux', arch: 'x64' })).toBe('absent');
      expect(() => lstatSync(link)).toThrow();
    },
  );

  it('links nothing, and leaves nothing behind, when the run folder cannot be written', () => {
    const { scriptsDir, run, link } = layout('executable');
    chmodSync(run, 0o500);
    try {
      expect(linkNativeClient({ link, scriptsDir, platform: 'linux', arch: 'x64' })).toBe('absent');
    } finally {
      chmodSync(run, 0o700);
    }
    expect(readdirSync(run)).toEqual([]);
  });

  it('links nothing for a platform without a build', () => {
    const { scriptsDir, run, link } = layout('executable');
    expect(linkNativeClient({ link, scriptsDir, platform: 'linux', arch: 'ppc64' })).toBe('absent');
    expect(readdirSync(run)).toEqual([]);
  });

  it('removes a link, and is quiet when there is none', () => {
    const { scriptsDir, run, link } = layout('executable');
    symlinkSync(join(scriptsDir, 'old'), link);
    removeNativeClientLink(link);
    expect(readdirSync(run)).toEqual([]);
    expect(() => {
      removeNativeClientLink(link);
    }).not.toThrow();
  });
});

describe('the native client link on Windows', () => {
  it('links nothing', () => {
    const root = mkdtempSync(join(tmpdir(), 'aka-nl-win-'));
    try {
      const link = join(root, 'hook-client-1.0.0');
      expect(linkNativeClient({ link, scriptsDir: root, platform: 'win32', arch: 'x64' })).toBe(
        'absent',
      );
      expect(readdirSync(root)).toEqual([]);
    } finally {
      removeTree(root);
    }
  });
});
