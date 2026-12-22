import { readFileSync } from 'node:fs';
import { basename } from 'node:path';

/** The scope and configuration of one Cowork session, read from its session record. */
export interface CoworkSessionMeta {
  localId: string;
  cliSessionId?: string;
  cwd?: string;
  createdAt?: number;
  lastActivityAt?: number;
  title?: string;
  model?: string;
  folders: string[];
  connectors: { name: string; url?: string }[];
  allowedDomains: string[];
}

/** The longest session title kept, in characters; a longer one is cut. */
export const COWORK_TITLE_MAX = 200;

type Json = Record<string, unknown>;

const isRecord = (v: unknown): v is Json =>
  typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);
const num = (v: unknown): number | undefined =>
  typeof v === 'number' && Number.isFinite(v) ? v : undefined;
const strings = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];

// `value` cut to `max` characters, counting a surrogate pair as one.
function capped(value: string | undefined, max: number): string | undefined {
  if (value === undefined || value.length <= max) return value;
  const chars = Array.from(value);
  return chars.length <= max ? value : chars.slice(0, max).join('');
}

function connectorsOf(v: unknown): CoworkSessionMeta['connectors'] {
  if (!Array.isArray(v)) return [];
  const out: CoworkSessionMeta['connectors'] = [];
  for (const entry of v) {
    if (!isRecord(entry)) continue;
    const name = str(entry.name) ?? str(entry.serverName);
    if (name === undefined) continue;
    const url = str(entry.url) ?? str(entry.serverUrl);
    out.push(url === undefined ? { name } : { name, url });
  }
  return out;
}

/**
 * Reads a `local_<id>.json` session record, picking named fields only so
 * account identity and the system prompt are never carried. Returns undefined
 * when the file cannot be read or is not a JSON object.
 */
export function readCoworkSessionMeta(path: string): CoworkSessionMeta | undefined {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return undefined;
  }
  if (!isRecord(raw)) return undefined;

  const meta: CoworkSessionMeta = {
    localId: str(raw.sessionId) ?? basename(path, '.json'),
    folders: strings(raw.userSelectedFolders),
    connectors: connectorsOf(raw.remoteMcpServersConfig),
    allowedDomains: strings(raw.egressAllowedDomains),
  };
  const optional = {
    cliSessionId: str(raw.cliSessionId),
    cwd: str(raw.cwd),
    createdAt: num(raw.createdAt),
    lastActivityAt: num(raw.lastActivityAt),
    title: capped(str(raw.title), COWORK_TITLE_MAX),
    model: str(raw.model),
  };
  for (const [key, value] of Object.entries(optional)) {
    if (value !== undefined) Object.assign(meta, { [key]: value });
  }
  return meta;
}
