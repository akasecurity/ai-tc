// The commands hooks.json gives the host for the hooks the server answers, run as
// the host runs them. Each starts the native client the server has linked, with
// no second shell in between, and the hook client script in every other case.
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../../../test/helpers/remove-tree.ts';
import { nativeClientLinkPath, runDir, socketPath } from '../../../src/hooks/hook-server/paths.ts';

const PLUGIN_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const read = (file: string): unknown => JSON.parse(readFileSync(join(PLUGIN_ROOT, file), 'utf8'));
const { version } = read('package.json') as { version: string };
const { hooks } = read('hooks/hooks.json') as {
  hooks: Record<string, { hooks: { command: string }[] }[]>;
};
const commands = Object.values(hooks)
  .flatMap((entries) => entries.flatMap((entry) => entry.hooks.map((hook) => hook.command)))
  .filter((command) => command.includes('hook-client.sh'));
const hookOf = (command: string): string => command.slice(command.lastIndexOf(' ') + 1);

// A program that prints its own name, its arguments and its input.
const recorder = (name: string): string =>
  `#!/bin/sh\nprintf '%s|' ${name} "$@"\nprintf '%s' "$(cat)"\n`;

describe.skipIf(process.platform === 'win32')('the hook client commands in hooks.json', () => {
  let root: string;
  let home: string;
  let scripts: string;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'aka hook command '));
    home = join(root, 'home');
    scripts = join(root, 'plugin', 'scripts');
    mkdirSync(runDir(home), { recursive: true });
    mkdirSync(scripts, { recursive: true });
    writeFileSync(join(scripts, 'hook-client.sh'), recorder('script'));
  });

  afterEach(() => {
    removeTree(root);
  });

  const linkClient = (forVersion = version): void => {
    writeFileSync(nativeClientLinkPath(home, forVersion), recorder('native'), { mode: 0o755 });
  };
  const run = (command: string, env: Record<string, string> = {}): string => {
    const result = spawnSync('/bin/sh', ['-c', command], {
      input: '{"a":1}',
      encoding: 'utf8',
      env: {
        PATH: '/usr/bin:/bin',
        HOME: home,
        CLAUDE_PLUGIN_ROOT: join(root, 'plugin'),
        ...env,
      },
    });
    expect(result.status).toBe(0);
    expect(result.stderr).toBe('');
    return result.stdout;
  };

  it('covers the five hooks the server answers', () => {
    expect(commands.map(hookOf).sort()).toEqual([
      'message-display',
      'post-tool-use',
      'pre-tool-use',
      'stop',
      'user-prompt-submit',
    ]);
  });

  it.each(commands.map((command) => [hookOf(command), command]))(
    '%s runs the linked native client of this plugin version, with the input on stdin',
    (hook, command) => {
      linkClient();
      expect(run(command)).toBe(`native|${hook}|${scripts}|${socketPath(home, version)}|{"a":1}`);
    },
  );

  it.each(commands.map((command) => [hookOf(command), command]))(
    '%s runs the hook client script when no client is linked, or either is switched off',
    (hook, command) => {
      const viaScript = `script|${hook}|{"a":1}`;
      expect(run(command)).toBe(viaScript);
      linkClient('0.0.0-other');
      expect(run(command)).toBe(viaScript);
      writeFileSync(nativeClientLinkPath(home, version), recorder('native'), { mode: 0o644 });
      expect(run(command)).toBe(viaScript);
      rmSync(nativeClientLinkPath(home, version));
      linkClient();
      expect(run(command, { AKA_NATIVE_CLIENT: '0' })).toBe(viaScript);
      expect(run(command, { AKA_HOOK_SERVER: '0' })).toBe(viaScript);
      expect(run(command, { HOME: '' })).toBe(viaScript);
    },
  );
});
