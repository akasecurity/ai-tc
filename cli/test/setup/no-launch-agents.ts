import type * as LocalOps from '@akasecurity/local-ops';
import { vi } from 'vitest';

// The Cowork import LaunchAgent installer writes a plist under the real
// ~/Library/LaunchAgents and bootstraps it with launchctl, whatever AKA home it
// is handed. Replacing the pair for every test file keeps a suite from
// installing a background job on the machine that runs it; a case that asserts
// an install passes its own stand-in through the command's injected deps.
//
// The pair is replaced in the module that defines it, so the shared toggle,
// which imports it from that module rather than from the package entry, reaches
// the stand-ins too; the package entry re-exports the same stand-ins.
const standIns = vi.hoisted(() => ({
  installCoworkImport: vi.fn(() => true),
  uninstallCoworkImport: vi.fn(() => true),
}));
vi.mock('../../../packages/local-ops/src/background-schedule.ts', async (importActual) => ({
  ...(await importActual<Record<string, unknown>>()),
  ...standIns,
}));
vi.mock('@akasecurity/local-ops', async (importActual) => ({
  ...(await importActual<typeof LocalOps>()),
  ...standIns,
}));
