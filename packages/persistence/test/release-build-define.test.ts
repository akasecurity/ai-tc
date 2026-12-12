import { afterEach, describe, expect, it, vi } from 'vitest';

import { releaseBuildDefine } from '../src/release-build-define.ts';

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('releaseBuildDefine', () => {
  it('marks the bundle as a release when AKA_RELEASE_BUILD=1', () => {
    vi.stubEnv('AKA_RELEASE_BUILD', '1');
    expect(releaseBuildDefine()).toEqual({ __AKA_RELEASE_BUILD__: 'true' });
  });

  it('marks the bundle as a development build when AKA_RELEASE_BUILD is unset', () => {
    vi.stubEnv('AKA_RELEASE_BUILD', undefined);
    expect(releaseBuildDefine()).toEqual({ __AKA_RELEASE_BUILD__: 'false' });
  });

  it('marks the bundle as a development build for any other value', () => {
    vi.stubEnv('AKA_RELEASE_BUILD', 'yes');
    expect(releaseBuildDefine()).toEqual({ __AKA_RELEASE_BUILD__: 'false' });
  });
});
