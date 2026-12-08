import type * as LocalOps from '@akasecurity/local-ops';
import { vi } from 'vitest';

// The Cowork import LaunchAgent installer writes a plist under the real
// ~/Library/LaunchAgents and bootstraps it with launchctl, whatever AKA home it
// is handed. Replacing the pair for every test file keeps a suite from
// installing a background job on the machine that runs it; a case that asserts
// an install passes its own stand-in through the command's injected deps.
vi.mock('@akasecurity/local-ops', async (importActual) => ({
  ...(await importActual<typeof LocalOps>()),
  installCoworkImport: vi.fn(() => true),
  uninstallCoworkImport: vi.fn(() => true),
}));
