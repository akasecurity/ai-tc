import type { BlockedDetectionInput } from '@akasecurity/persistence';
import type { CaptureRecord, DataGateway } from '@akasecurity/plugin-sdk';
import type { PolicyBundle } from '@akasecurity/schema';

export interface FakeGateway extends DataGateway {
  records: CaptureRecord[];
  consumed: string[];
  blocked: BlockedDetectionInput[];
}

export function fakeGateway(
  b: PolicyBundle,
  opts?: {
    consume?: (id: string) => Promise<boolean>;
    recordBlocked?: (entry: BlockedDetectionInput) => Promise<void>;
  },
): FakeGateway {
  const records: CaptureRecord[] = [];
  const consumed: string[] = [];
  const blocked: BlockedDetectionInput[] = [];
  return {
    records,
    consumed,
    blocked,
    recordCapture: (record) => {
      records.push(record);
      return Promise.resolve();
    },
    ensureInventory: () => Promise.resolve({}),
    recordAuditEvent: () => Promise.resolve(),
    recordLlmCall: () => Promise.resolve(),
    recordLlmCalls: () => Promise.resolve(),
    recordToolCalls: () => Promise.resolve(),
    recordConfigScan: () => Promise.resolve(),
    configInventoryReport: () =>
      Promise.resolve({
        scannedAt: null,
        skills: [],
        hooks: [],
        mcpServers: [],
        configFiles: [],
        topics: [],
      }),
    readSessionProvider: () => Promise.resolve(undefined),
    facets: () => Promise.resolve({ hosts: [], harnesses: [], osVersions: [], projects: [] }),
    getPolicyBundle: () => Promise.resolve(b),
    consumeException: (id) => {
      consumed.push(id);
      return opts?.consume ? opts.consume(id) : Promise.resolve(true);
    },
    recordBlockedDetection: (e) => {
      if (opts?.recordBlocked) return opts.recordBlocked(e);
      blocked.push(e);
      return Promise.resolve();
    },
    recentFindings: () => Promise.resolve([]),
    healthSummary: () =>
      Promise.resolve({
        findings: 0,
        byAction: {} as never,
        bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
        coverage: 0,
      }),
    activityByDay: () => Promise.resolve([]),
    tokenReports: () => Promise.resolve([]),
    knownContentHashes: () => Promise.resolve(new Set<string>()),
    scanLedger: () => Promise.resolve(new Map()),
    scanLedgerPaths: () => Promise.resolve([]),
    recordScanned: () => Promise.resolve(),
    getRuleProbeVerdict: () => Promise.resolve(undefined),
    setRuleProbeVerdict: () => Promise.resolve(),
    openAtRestKeysForPath: () => Promise.resolve([]),
    resolvedAtRestKeysForPath: () => Promise.resolve([]),
    insertResolution: () => Promise.resolve(),
    recordProjectEgress: () =>
      Promise.resolve({
        destinations: 0,
        endpoints: 0,
        callSites: 0,
        truncated: false,
        droppedFiles: [],
      }),
    close: () => Promise.resolve(),
  };
}
