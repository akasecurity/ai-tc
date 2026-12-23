import { spawn as nodeSpawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import type { Dirent } from 'node:fs';
import {
  closeSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  statSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, isAbsolute, join, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';

import { openLocalDatabase } from '@akasecurity/persistence';
import type { HandoffSession } from '@akasecurity/plugin-sdk';
import {
  buildHandoffDocument,
  claudeHandoffSession,
  codexHandoffSession,
  dataDir,
  gitTopLevel,
  HANDOFF_AGENTS,
  handoffFilePath,
  handoffPrompt,
  planHandoffLaunch,
  readHandoffGitState,
  writeHandoffFile,
} from '@akasecurity/plugin-sdk';
import type { BareCommandDeps } from '@akasecurity/plugin-sdk/bare-command';
import { isBareCommandUnsupported } from '@akasecurity/plugin-sdk/bare-command';
import type { HandoffAttributes, HandoffSource, HandoffTarget } from '@akasecurity/schema';
import { SOURCE_TOOL } from '@akasecurity/schema';

import { HOME_OPTION, homeBase } from '../lib/args.ts';

// The name each target agent is given on the command line.
const TARGET_NAMES: Readonly<Record<string, HandoffTarget>> = {
  claude: SOURCE_TOOL.ClaudeCode,
  codex: SOURCE_TOOL.Codex,
  cursor: SOURCE_TOOL.Cursor,
  copilot: SOURCE_TOOL.Copilot,
  antigravity: SOURCE_TOOL.Antigravity,
};

const USAGE = `Usage: aka handoff <${Object.keys(TARGET_NAMES).join(' | ')}> [--session <id>] [--print] [--home <dir>]

Continues the current task in another agent. Writes a handoff file for the most
recent Claude Code or Codex session of this repository, with secrets masked, and
starts the chosen agent here with a prompt that points at the file.

  --session <id>  Hand off this session instead of the most recent one.
  --print         Print the prompt and the file path; start nothing.
  --home <dir>    Use an alternate AKA home instead of ~/.aka.
`;

/** The part of a started child process `aka handoff` listens to. */
export interface HandoffChild {
  on(event: 'spawn', listener: () => void): unknown;
  on(event: 'error', listener: (error: Error) => void): unknown;
  on(event: 'exit', listener: (code: number | null) => void): unknown;
}

export type HandoffSpawn = (
  file: string,
  args: readonly string[],
  options: { cwd: string; shell?: true; stdio: 'inherit' },
) => HandoffChild;

/** Collaborators of `aka handoff`, replaceable so tests never start a real agent. */
export interface HandoffDeps {
  /** The user's home directory, where the agents keep their sessions. Default: the OS home. */
  userHome?: string | undefined;
  /** The directory to hand off from and start the agent in. Default: the working directory. */
  cwd?: string | undefined;
  spawn?: HandoffSpawn | undefined;
  bareCommand?: BareCommandDeps | undefined;
  now?: (() => Date) | undefined;
}

// How much of a session file is read to learn which directory it belongs to.
const HEAD_BYTES = 1024 * 1024;

// How many of the newest session files are looked at for one of this repository.
const MAX_CANDIDATES = 500;

interface SessionSource {
  /** Every session file of this agent under the user's home. */
  files: (userHome: string) => string[];
  read: (jsonl: string) => HandoffSession | undefined;
}

function entries(dir: string): Dirent[] {
  try {
    return readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
}

// Claude Code keeps one directory per project, each holding one file per session.
function claudeSessionFiles(userHome: string): string[] {
  const projects = join(userHome, '.claude', 'projects');
  return entries(projects)
    .filter((project) => project.isDirectory())
    .flatMap((project) =>
      entries(join(projects, project.name))
        .filter((file) => file.isFile() && file.name.endsWith('.jsonl'))
        .map((file) => join(projects, project.name, file.name)),
    );
}

// Codex keeps its rollout files under sessions/<year>/<month>/<day>.
function codexSessionFiles(userHome: string): string[] {
  const walk = (dir: string, depth: number): string[] =>
    entries(dir).flatMap((entry) => {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) return depth > 0 ? walk(path, depth - 1) : [];
      return entry.isFile() && /^rollout-.*\.jsonl$/.test(entry.name) ? [path] : [];
    });
  return walk(join(userHome, '.codex', 'sessions'), 3);
}

const SOURCES: Record<HandoffSource, SessionSource> = {
  [SOURCE_TOOL.ClaudeCode]: { files: claudeSessionFiles, read: claudeHandoffSession },
  [SOURCE_TOOL.Codex]: { files: codexSessionFiles, read: codexHandoffSession },
};

interface Candidate {
  source: HandoffSource;
  path: string;
  modifiedMs: number;
}

// Session files of `sources`, newest first. A file that cannot be read is left out.
function candidates(sources: readonly HandoffSource[], userHome: string): Candidate[] {
  const found: Candidate[] = [];
  for (const source of sources) {
    for (const path of SOURCES[source].files(userHome)) {
      try {
        found.push({ source, path, modifiedMs: statSync(path).mtimeMs });
      } catch {
        // Removed since it was listed.
      }
    }
  }
  return found.sort((a, b) => b.modifiedMs - a.modifiedMs);
}

function headOf(path: string): string {
  const fd = openSync(path, 'r');
  try {
    const buffer = Buffer.alloc(HEAD_BYTES);
    return buffer.toString('utf8', 0, readSync(fd, buffer, 0, HEAD_BYTES, 0));
  } finally {
    closeSync(fd);
  }
}

function realPath(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return resolve(path);
  }
}

function isInside(root: string, dir: string): boolean {
  const rel = relative(root, realPath(dir));
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

function readSession(candidate: Candidate): HandoffSession | undefined {
  try {
    return SOURCES[candidate.source].read(readFileSync(candidate.path, 'utf8'));
  } catch {
    return undefined;
  }
}

// The session to hand off: the one `sessionId` names, or the most recent one of
// another agent than `target` that was working inside `repoRoot`.
function findSession(
  target: HandoffTarget,
  sessionId: string | undefined,
  repoRoot: string,
  userHome: string,
): HandoffSession | undefined {
  const allSources = Object.keys(SOURCES) as HandoffSource[];
  if (sessionId !== undefined) {
    const named = candidates(allSources, userHome).find((c) =>
      basename(c.path).includes(sessionId),
    );
    return named === undefined ? undefined : readSession(named);
  }
  const sources = allSources.filter((source) => source !== target);
  for (const candidate of candidates(sources, userHome).slice(0, MAX_CANDIDATES)) {
    let cwd: string | undefined;
    try {
      cwd = SOURCES[candidate.source].read(headOf(candidate.path))?.cwd;
    } catch {
      continue;
    }
    if (cwd === undefined || !isInside(repoRoot, cwd)) continue;
    const session = readSession(candidate);
    if (session !== undefined) return session;
  }
  return undefined;
}

// Writes the `handoff` audit event. A store that cannot be written costs the
// record, never the handoff.
function recordHandoff(dir: string, attributes: HandoffAttributes, at: Date): void {
  try {
    const db = openLocalDatabase(dir);
    try {
      const root = db.auditEvents.findById(attributes.session_id);
      db.auditEvents.insertAuditEvent({
        id: randomUUID(),
        eventType: 'handoff',
        startedAt: at.toISOString(),
        // Hung off the session's root only when the store holds one.
        ...(root?.event_type === 'session' ? { parentId: root.id, rootSessionId: root.id } : {}),
        attributes,
      });
    } finally {
      db.close();
    }
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    process.stderr.write(`aka handoff: could not record the handoff: ${reason}\n`);
  }
}

// Starts the agent and resolves once it has exited or failed to start.
function launch(
  spawn: HandoffSpawn,
  plan: { file: string; args: readonly string[]; options: { cwd: string; shell?: true } },
): Promise<{ started: boolean; exitCode: number }> {
  return new Promise((done) => {
    // The terminal's interrupt goes to the agent, which decides what it means;
    // this process waits for the agent to exit.
    const ignoreInterrupt = (): void => undefined;
    process.on('SIGINT', ignoreInterrupt);
    const finish = (started: boolean, exitCode: number): void => {
      process.off('SIGINT', ignoreInterrupt);
      done({ started, exitCode });
    };
    let started = false;
    let child: HandoffChild;
    try {
      child = spawn(plan.file, plan.args, { ...plan.options, stdio: 'inherit' });
    } catch {
      finish(false, 1);
      return;
    }
    child.on('spawn', () => {
      started = true;
    });
    child.on('error', () => {
      if (!started) finish(false, 1);
    });
    child.on('exit', (code) => {
      finish(true, code ?? 1);
    });
  });
}

export async function runHandoff(argv: string[], deps: HandoffDeps = {}): Promise<void> {
  let parsed: {
    values: { home?: string; session?: string; print?: boolean; help?: boolean };
    positionals: string[];
  };
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        ...HOME_OPTION,
        session: { type: 'string' },
        print: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
    });
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    process.stderr.write(`aka handoff: ${reason}\n\n${USAGE}`);
    process.exitCode = 1;
    return;
  }
  const { values, positionals } = parsed;
  if (values.help === true) {
    process.stdout.write(USAGE);
    return;
  }
  const name = positionals[0];
  const target =
    positionals.length === 1 && name !== undefined && Object.hasOwn(TARGET_NAMES, name)
      ? TARGET_NAMES[name]
      : undefined;
  if (target === undefined) {
    process.stderr.write(USAGE);
    process.exitCode = 1;
    return;
  }

  const cwd = realPath(deps.cwd ?? process.cwd());
  const bareCommand = deps.bareCommand ?? {};
  const repoRoot = realPath(gitTopLevel(cwd, bareCommand) ?? cwd);
  const session = findSession(target, values.session, repoRoot, deps.userHome ?? homedir());
  if (session === undefined) {
    process.stderr.write(
      values.session === undefined
        ? `aka handoff: no Claude Code or Codex session was found for ${repoRoot}\n`
        : `aka handoff: no Claude Code or Codex session matches ${values.session}\n`,
    );
    process.exitCode = 1;
    return;
  }

  const now = (deps.now ?? (() => new Date()))();
  const dir = dataDir(homeBase(values.home));
  const document = buildHandoffDocument({
    session,
    git: readHandoffGitState(cwd, bareCommand),
    writtenAt: now.toISOString(),
  });
  const file = handoffFilePath(dir, session.source, session.sessionId);
  writeHandoffFile(file, document.text);

  const agent = HANDOFF_AGENTS[target];
  const prompt = handoffPrompt(file);
  const attributes = (launched: boolean): HandoffAttributes => ({
    source_tool: session.source,
    target_tool: target,
    session_id: session.sessionId,
    masked_count: document.maskedCount,
    launched,
  });
  const masked = `${String(document.maskedCount)} ${document.maskedCount === 1 ? 'value' : 'values'} masked`;
  process.stdout.write(
    `Handoff file for the ${HANDOFF_AGENTS[session.source].label} session ${session.sessionId}:\n  ${file} (${masked})\n`,
  );
  const printPrompt = (): void => {
    process.stdout.write(
      `\nStart ${agent.label} in this directory with this prompt:\n  ${prompt}\n`,
    );
  };
  if (target === SOURCE_TOOL.Codex && session.source === SOURCE_TOOL.ClaudeCode) {
    process.stdout.write(
      'Codex can also bring in the whole session itself: run /import inside Codex.\n',
    );
  }

  if (values.print === true) {
    printPrompt();
    recordHandoff(dir, attributes(false), now);
    return;
  }

  let plan: ReturnType<typeof planHandoffLaunch>;
  try {
    plan = planHandoffLaunch(target, file, cwd, bareCommand);
  } catch (error) {
    if (!isBareCommandUnsupported(error)) throw error;
    process.stderr.write(`aka handoff: could not start ${agent.command}: ${error.reason}\n`);
    printPrompt();
    recordHandoff(dir, attributes(false), now);
    process.exitCode = 1;
    return;
  }

  const spawn: HandoffSpawn =
    deps.spawn ?? ((spawnFile, args, options) => nodeSpawn(spawnFile, [...args], options));
  const running = launch(spawn, plan);
  const { started, exitCode } = await running;
  recordHandoff(dir, attributes(started), now);
  if (!started) {
    process.stderr.write(
      `aka handoff: could not start ${agent.command}; is ${agent.label} installed and on your PATH?\n`,
    );
    printPrompt();
  }
  process.exitCode = exitCode;
}
