import { describe, expect, it } from 'vitest';

import { ActivitySession } from '../../src/zod/activity.ts';
import { COWORK_GRANTS_ATTRIBUTE, CoworkGrants, CoworkLastRun } from '../../src/zod/cowork.ts';
import { WorkspaceSettings } from '../../src/zod/local.ts';

const grants = {
  folders: ['/Users/a/project'],
  connectors: [{ name: 'Gmail', url: 'https://mcp.example.com/gmail' }, { name: 'Local' }],
  allowedDomains: ['example.com'],
  model: 'claude-sonnet-4-5',
  title: 'Weekly report',
  permissionMode: 'default',
  tools: ['Read', 'Write'],
  mcpServers: ['gmail'],
  plugins: ['aka'],
  observedAt: '2026-12-08T10:00:00.000Z',
};

describe('CoworkGrants', () => {
  it('parses a full sample', () => {
    expect(CoworkGrants.safeParse(grants).success).toBe(true);
  });

  it('parses with only the required fields', () => {
    const { observedAt, folders, connectors, allowedDomains, tools, mcpServers, plugins } = grants;
    const required = {
      observedAt,
      folders,
      connectors,
      allowedDomains,
      tools,
      mcpServers,
      plugins,
    };
    expect(CoworkGrants.safeParse(required).success).toBe(true);
  });

  it('rejects an unknown key such as emailAddress', () => {
    expect(CoworkGrants.safeParse({ ...grants, emailAddress: 'a@b.c' }).success).toBe(false);
  });

  it('rejects a non-ISO observedAt', () => {
    expect(CoworkGrants.safeParse({ ...grants, observedAt: 'yesterday' }).success).toBe(false);
  });

  it('names the attribute key', () => {
    expect(COWORK_GRANTS_ATTRIBUTE).toBe('cowork_grants');
  });
});

describe('WorkspaceSettings.coworkImport', () => {
  it('defaults to on', () => {
    expect(WorkspaceSettings.parse({}).coworkImport).toBe('on');
  });

  it('accepts off', () => {
    expect(WorkspaceSettings.parse({ coworkImport: 'off' }).coworkImport).toBe('off');
  });

  it('reads a bad value as on without failing the rest of the settings', () => {
    const parsed = WorkspaceSettings.safeParse({
      coworkImport: false,
      historicalAccess: 'full',
    });
    expect(parsed.success).toBe(true);
    expect(parsed.data?.coworkImport).toBe('on');
    expect(parsed.data?.historicalAccess).toBe('full');
  });
});

describe('ActivitySession.coworkGrants', () => {
  it('is optional on the session shape', () => {
    expect(ActivitySession.shape.coworkGrants.safeParse(undefined).success).toBe(true);
    expect(ActivitySession.shape.coworkGrants.safeParse(grants).success).toBe(true);
    expect(ActivitySession.shape.coworkGrants.safeParse({ ...grants, x: 1 }).success).toBe(false);
  });
});

describe('CoworkLastRun', () => {
  const at = '2026-12-08T10:00:00.000Z';

  it('accepts an imported run with its counts and a skipped run with its reason', () => {
    expect(CoworkLastRun.parse({ status: 'imported', at, sessions: 3, findings: 1 })).toEqual({
      status: 'imported',
      at,
      sessions: 3,
      findings: 1,
    });
    expect(CoworkLastRun.parse({ status: 'skipped', at, reason: 'locked' }).status).toBe('skipped');
    expect(
      CoworkLastRun.parse({ status: 'skipped', at, reason: 'disabled', jobRemovalFailed: true }),
    ).toMatchObject({ jobRemovalFailed: true });
  });

  it.each([
    { status: 'imported', at, sessions: -1, findings: 0 },
    { status: 'imported', at, findings: 0 },
    { status: 'skipped', at, reason: 'unknown' },
    { status: 'skipped', at: 'yesterday', reason: 'error' },
    { status: 'failed', at },
    { status: 'skipped', at, reason: 'disabled', jobRemovalFailed: false },
  ])('rejects %j', (value) => {
    expect(CoworkLastRun.safeParse(value).success).toBe(false);
  });
});
