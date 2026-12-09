import { existsSync, mkdtempSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  disableCoworkImport,
  enableCoworkImport,
  installCoworkImport,
  uninstallCoworkImport,
} from '@akasecurity/local-ops';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../test/helpers/remove-tree.ts';

// The setup file wired in vitest.config.ts replaces the Cowork job installer and
// uninstaller. These cases call the shared toggle with no installer of their
// own, so it reaches whichever pair its module imported: the stand-ins, never
// the ones that write under ~/Library/LaunchAgents and run launchctl.

describe('the Cowork job seams a suite starts with', () => {
  let base: string;

  beforeEach(() => {
    base = join(mkdtempSync(join(tmpdir(), 'aka-launch-guard-')), '.aka');
    vi.mocked(installCoworkImport).mockClear();
    vi.mocked(uninstallCoworkImport).mockClear();
  });

  afterEach(() => {
    removeTree(join(base, '..'));
  });

  it('turns the import on through the stand-in installer', () => {
    expect(enableCoworkImport(base, { platform: 'darwin', managed: null })).toBe('installed');
    expect(vi.mocked(installCoworkImport)).toHaveBeenCalledTimes(1);
  });

  it('turns the import off through the stand-in uninstaller', () => {
    expect(disableCoworkImport(base, { platform: 'darwin', managed: null })).toEqual({});
    expect(vi.mocked(uninstallCoworkImport)).toHaveBeenCalledTimes(1);
  });

  it('leaves no LaunchAgents directory under the home', () => {
    enableCoworkImport(base, { platform: 'darwin', managed: null });
    expect(existsSync(join(homedir(), 'Library', 'LaunchAgents'))).toBe(false);
  });
});
