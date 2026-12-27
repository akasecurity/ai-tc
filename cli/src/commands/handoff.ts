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
import { printableForTerminal } from '@akasecurity/plugin-runtime';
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
import type {
  HandoffAttributes,
  HandoffSession,
  HandoffSource,
  HandoffTarget,
} from '@akasecurity/schema';
import { HandoffTarget as HandoffTargets, SOURCE_TOOL } from '@akasecurity/schema';

import { HOME_OPTION, homeBase } from '../lib/args.ts';

// Each target agent by the word that names it on the command line.
const TARGET_BY_NAME: ReadonlyMap<string, HandoffTarget> = new Map(
  HandoffTargets.options.map((target) => [HANDOFF_AGENTS[target].name, target]),
);

const USAGE = `Usage: aka handoff <${[...TARGET_BY_NAME.keys()].join(' | ')}> [--session <id>] [--print] [--home <dir>]

Continues the current task in another agent. Writes a handoff file for the most
recent Claude Code or Codex session of this repository, with secrets masked, and
starts the chosen agent here with a prompt that points at the file.

  --session <id>  Hand off this session of this repository, named by its whole
                  id, instead of the most recent one.
  --print         Write the file and print the prompt and the file path; start
                  no agent.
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

// How much of a session file is read to learn which directory it belongs to:
// a short read first, and a longer one when the short one names no directory.
const HEAD_BYTES = [64 * 1024, 1024 * 1024] as const;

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

function headOf(path: string, bytes: number): string {
  const fd = openSync(path, 'r');
  try {
    const buffer = Buffer.alloc(bytes);
    return buffer.toString('utf8', 0, readSync(fd, buffer, 0, bytes, 0));
  } finally {
    closeSync(fd);
  }
}

// The directory a session file was working in, read from its first records.
function directoryOf(candidate: Candidate): string | undefined {
  try {
    const size = statSync(candidate.path).size;
    for (const bytes of HEAD_BYTES) {
      const cwd = SOURCES[candidate.source].read(headOf(candidate.path, bytes))?.cwd;
      if (cwd !== undefined || size <= bytes) return cwd;
    }
  } catch {
    // Unreadable: it names no directory.
  }
  return undefined;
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

// A value read from a transcript, an argument or the file system, made safe to
// print: without control characters, and bounded.
const shown = (text: string): string => printableForTerminal(text, 4096);

const ALL_SOURCES = Object.keys(SOURCES) as HandoffSource[];

// A session file's name without its extension.
const stem = (path: string): string => basename(path).replace(/\.jsonl$/, '');

// The session whose id is exactly `sessionId`, from any agent and any
// repository. The file name only narrows the search: a session is the one
// named when its own id, or its file's whole stem, is `sessionId`.
function findNamedSession(sessionId: string, userHome: string): HandoffSession | undefined {
  for (const candidate of candidates(ALL_SOURCES, userHome)) {
    if (!basename(candidate.path).includes(sessionId)) continue;
    const session = readSession(candidate);
    if (session === undefined) continue;
    if (session.sessionId === sessionId || stem(candidate.path) === sessionId) return session;
  }
  return undefined;
}

// The most recent session of another agent than `target` that was working
// inside `repoRoot`.
function findRecentSession(
  target: HandoffTarget,
  repoRoot: string,
  userHome: string,
): HandoffSession | undefined {
  const sources = ALL_SOURCES.filter((source) => source !== target);
  for (const candidate of candidates(sources, userHome)) {
    const cwd = directoryOf(candidate);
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
    process.stderr.write(`aka handoff: could not record the handoff: ${shown(reason)}\n`);
  }
}

// Starts the agent and resolves once it has exited or failed to start.
// `onStarted` runs once, as soon as the agent is running.
function launch(
  spawn: HandoffSpawn,
  plan: { file: string; args: readonly string[]; options: { cwd: string; shell?: true } },
  onStarted: () => void,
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
    const markStarted = (): void => {
      if (started) return;
      started = true;
      onStarted();
    };
    let child: HandoffChild;
    try {
      child = spawn(plan.file, plan.args, { ...plan.options, stdio: 'inherit' });
    } catch {
      finish(false, 1);
      return;
    }
    child.on('spawn', markStarted);
    child.on('error', () => {
      if (!started) finish(false, 1);
    });
    child.on('exit', (code) => {
      markStarted();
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
    positionals.length === 1 && name !== undefined ? TARGET_BY_NAME.get(name) : undefined;
  if (target === undefined) {
    process.stderr.write(USAGE);
    process.exitCode = 1;
    return;
  }
  const sessionId = values.session?.trim();
  if (sessionId === '') {
    process.stderr.write(`aka handoff: --session needs a session id\n\n${USAGE}`);
    process.exitCode = 1;
    return;
  }

  const cwd = realPath(deps.cwd ?? process.cwd());
  const bareCommand = deps.bareCommand ?? {};
  const repoRoot = realPath(gitTopLevel(cwd, bareCommand) ?? cwd);
  const userHome = deps.userHome ?? homedir();
  const session =
    sessionId === undefined
      ? findRecentSession(target, repoRoot, userHome)
      : findNamedSession(sessionId, userHome);
  if (session === undefined) {
    process.stderr.write(
      sessionId === undefined
        ? `aka handoff: no Claude Code or Codex session was found for ${shown(repoRoot)}\n`
        : `aka handoff: no Claude Code or Codex session has the id ${shown(sessionId)}\n`,
    );
    process.exitCode = 1;
    return;
  }
  // A named session is handed off only from the repository it worked in.
  if (sessionId !== undefined && (session.cwd === undefined || !isInside(repoRoot, session.cwd))) {
    process.stderr.write(
      `aka handoff: session ${shown(sessionId)} was working in ${shown(session.cwd ?? 'an unrecorded directory')}, not in ${shown(repoRoot)}\n`,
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
  try {
    writeHandoffFile(file, document.text);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    process.stderr.write(`aka handoff: could not write the handoff file: ${shown(reason)}\n`);
    process.exitCode = 1;
    return;
  }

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
    `Handoff file for the ${HANDOFF_AGENTS[session.source].label} session ${shown(session.sessionId)}:\n  ${shown(file)} (${masked})\n`,
  );
  const printPrompt = (): void => {
    process.stdout.write(
      `\nStart ${agent.label} in this directory with this prompt:\n  ${shown(prompt)}\n`,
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
    process.stderr.write(`aka handoff: could not start ${agent.command}: ${shown(error.reason)}\n`);
    printPrompt();
    recordHandoff(dir, attributes(false), now);
    process.exitCode = 1;
    return;
  }

  const spawn: HandoffSpawn =
    deps.spawn ?? ((spawnFile, args, options) => nodeSpawn(spawnFile, [...args], options));
  // Recorded as soon as the agent is running, so the record does not depend on
  // this process outliving it.
  const { started, exitCode } = await launch(spawn, plan, () => {
    recordHandoff(dir, attributes(true), now);
  });
  if (!started) {
    recordHandoff(dir, attributes(false), now);
    process.stderr.write(
      `aka handoff: could not start ${agent.command}; is ${agent.label} installed and on your PATH?\n`,
    );
    printPrompt();
  }
  process.exitCode = exitCode;
}
