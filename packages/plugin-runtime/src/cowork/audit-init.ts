/** The session setup recorded by the first `system/init` record of an audit log. */
export interface CoworkAuditInit {
  tools: string[];
  mcpServers: string[];
  plugins: string[];
  permissionMode?: string;
  claudeCodeVersion?: string;
}

type Json = Record<string, unknown>;

const isRecord = (v: unknown): v is Json =>
  typeof v === 'object' && v !== null && !Array.isArray(v);
const names = (v: unknown): string[] => {
  if (!Array.isArray(v)) return [];
  const out: string[] = [];
  for (const entry of v) {
    if (isRecord(entry) && typeof entry.name === 'string') out.push(entry.name);
  }
  return out;
};

/** Parses the first `system/init` record of an `audit.jsonl` body; undefined when absent. */
export function parseAuditInit(jsonl: string): CoworkAuditInit | undefined {
  for (const line of jsonl.split('\n')) {
    if (line.trim() === '') continue;
    let rec: unknown;
    try {
      rec = JSON.parse(line);
    } catch {
      continue;
    }
    if (!isRecord(rec) || rec.type !== 'system' || rec.subtype !== 'init') continue;
    const init: CoworkAuditInit = {
      tools: Array.isArray(rec.tools)
        ? rec.tools.filter((t): t is string => typeof t === 'string')
        : [],
      mcpServers: names(rec.mcp_servers),
      plugins: names(rec.plugins),
    };
    if (typeof rec.permissionMode === 'string') init.permissionMode = rec.permissionMode;
    if (typeof rec.claude_code_version === 'string') {
      init.claudeCodeVersion = rec.claude_code_version;
    }
    return init;
  }
  return undefined;
}
