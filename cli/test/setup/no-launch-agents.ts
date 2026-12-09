import type * as LocalOps from '@akasecurity/local-ops';
import { vi } from 'vitest';

// The Cowork import and background-sync LaunchAgent installers write a plist
// under the real ~/Library/LaunchAgents and bootstrap it with launchctl,
// whatever AKA home they are handed. Replacing both pairs for every test file keeps a suite from
// installing a background job on the machine that runs it; a case that asserts
// an install passes its own stand-in through the command's injected deps.
vi.mock('@akasecurity/local-ops', async (importActual) => ({
  ...(await importActual<typeof LocalOps>()),
  installCoworkImport: vi.fn(),
  uninstallCoworkImport: vi.fn(),
  installBackgroundSync: vi.fn(() => true),
  uninstallBackgroundSync: vi.fn(),
}));
