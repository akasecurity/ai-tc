import { describe, expect, it } from 'vitest';

import { parseAuditInit } from '../../src/cowork/audit-init.ts';

const init = {
  type: 'system',
  subtype: 'init',
  tools: ['Bash', 'Read'],
  mcp_servers: [{ name: 'srv', status: 'connected' }, { status: 'x' }],
  plugins: [{ name: 'plug', path: '/p', source: 's' }],
  permissionMode: 'default',
  claude_code_version: '2.1.0',
};

describe('parseAuditInit', () => {
  it('reads tools, servers, plugins and settings from the system/init record', () => {
    const jsonl = [
      JSON.stringify({ type: 'user', message: 'hi' }),
      JSON.stringify(init),
      JSON.stringify({ type: 'assistant' }),
    ].join('\n');
    expect(parseAuditInit(jsonl)).toEqual({
      tools: ['Bash', 'Read'],
      mcpServers: ['srv'],
      plugins: ['plug'],
      permissionMode: 'default',
      claudeCodeVersion: '2.1.0',
    });
  });

  it('skips malformed lines before the init record', () => {
    expect(parseAuditInit(`{broken\n\n${JSON.stringify(init)}`)?.tools).toEqual(['Bash', 'Read']);
  });

  it('defaults absent lists to empty and omits absent scalars', () => {
    expect(parseAuditInit(JSON.stringify({ type: 'system', subtype: 'init' }))).toEqual({
      tools: [],
      mcpServers: [],
      plugins: [],
    });
  });

  it('returns undefined when there is no init record', () => {
    expect(parseAuditInit(JSON.stringify({ type: 'system', subtype: 'other' }))).toBeUndefined();
    expect(parseAuditInit('')).toBeUndefined();
  });
});
