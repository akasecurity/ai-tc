// A development build refuses to open the live store (packages/persistence
// src/live-store-guard.ts); a release build opens it. What separates the two is
// the `__AKA_RELEASE_BUILD__` constant a bundler bakes in from AKA_RELEASE_BUILD
// at build time. A bundle config that drops the define, or a release workflow
// that builds without the variable, ships an artifact that refuses every user's
// store — so both halves are held here against the tracked tree.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { REPO_ROOT, trackedFiles } from './helpers/lint-invocations.js';
import { releaseWorkflows } from './helpers/release-workflows.js';
import { dropComments } from './helpers/workflow.js';

const TSUP_CONFIG = /(?:^|\/)tsup(?:\.[^/]+)?\.config\.ts$/;
const DEFINE = /\bdefine:\s*releaseBuildDefine\(\)/;
const PERSISTENCE = '@akasecurity/persistence';
/** A step that writes a bundle a release ships. */
const BUILDS_A_BUNDLE = /turbo run build|build:sea|bundle:extension|\bpack\b/;
const MARKER = /^\s*AKA_RELEASE_BUILD:\s*'1'\s*$/m;

const read = (file) => readFileSync(join(REPO_ROOT, file), 'utf8');

/** The tsup configs of every package that bundles the store. */
function storeBundlingConfigs() {
  return trackedFiles()
    .filter((f) => TSUP_CONFIG.test(f))
    .filter((f) => {
      const manifest = JSON.parse(read(join(dirname(f), 'package.json')));
      return [manifest.dependencies, manifest.devDependencies].some(
        (deps) => deps !== undefined && PERSISTENCE in deps,
      );
    })
    .sort();
}

describe('the release marker', () => {
  it('is defined by every tsup config whose package bundles the store', () => {
    const configs = storeBundlingConfigs();
    expect(configs).toContain('cli/tsup.config.ts');
    expect(configs).toContain('plugins/claude-code/tsup.config.ts');
    const missing = configs.filter((f) => !DEFINE.test(read(f)));
    expect(missing, 'tsup configs that bundle the store without releaseBuildDefine()').toEqual([]);
  });

  it('is set by every release workflow that builds a bundle', () => {
    const building = releaseWorkflows().filter((f) => BUILDS_A_BUNDLE.test(dropComments(read(f))));
    expect(building).toContain('.github/workflows/release-cli.yml');
    expect(building).toContain('.github/workflows/release-binaries.yml');
    const missing = building.filter((f) => !MARKER.test(dropComments(read(f))));
    expect(missing, "release workflows that build without AKA_RELEASE_BUILD: '1'").toEqual([]);
  });

  it('is part of the build task hash, so a release never replays a development build', () => {
    // turbo.json is JSONC; the build task's `env` line is read as text.
    const turbo = read('turbo.json');
    const build = turbo.slice(turbo.indexOf('"build": {'));
    const env = /"env":\s*\[([^\]]*)\]/.exec(build.slice(0, build.indexOf('}')));
    expect(env?.[1]).toContain('"AKA_RELEASE_BUILD"');
  });
});
