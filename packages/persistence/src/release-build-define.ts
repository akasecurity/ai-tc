/** The build variable a release workflow sets to mark the artifact it builds. */
export const RELEASE_BUILD_ENV = 'AKA_RELEASE_BUILD';

/**
 * The bundler `define` that bakes the release marker into an artifact, read by
 * `isReleaseBuild` in live-store-guard.ts. Every bundle that includes this
 * package spreads it into its tsup config. `AKA_RELEASE_BUILD=1` at build time
 * marks a release; anything else marks a development build.
 */
export function releaseBuildDefine(): Record<string, string> {
  return { __AKA_RELEASE_BUILD__: JSON.stringify(process.env[RELEASE_BUILD_ENV] === '1') };
}
