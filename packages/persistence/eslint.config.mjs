// @ts-check
import { base, noDrizzleImports, rootConfigFiles } from '@akasecurity/eslint-config';

export default [
  ...base,
  ...noDrizzleImports,
  {
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },
  {
    // live-store-guard.ts reads AKA_ALLOW_LIVE_STORE, the opt-in that lets a
    // development build open the live store. Every other module in this
    // package still fails lint on a process.env read.
    files: ['src/live-store-guard.ts'],
    rules: {
      'n/no-process-env': 'off',
    },
  },
  {
    // release-build-define.ts reads AKA_RELEASE_BUILD while a bundle is being
    // built, to bake the release marker into it. It runs in the build, never in
    // a shipped artifact.
    files: ['src/release-build-define.ts'],
    rules: {
      'n/no-process-env': 'off',
    },
  },
  ...rootConfigFiles,
];
