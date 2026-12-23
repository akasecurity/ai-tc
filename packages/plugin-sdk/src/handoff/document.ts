import { scanText } from '../mask.ts';
import { HANDOFF_AGENTS } from './agents.ts';
import type { HandoffSession } from './session.ts';

/** The largest handoff document written, in UTF-8 bytes, unless a caller asks for another. */
export const HANDOFF_MAX_BYTES = 32 * 1024;

// How many of the most recent prompts and replies a document quotes.
const RECENT_PROMPTS = 5;
const LAST_REPLIES = 3;

/** What `scanText` returns in place of a text it could not scan. */
const UNSCANNED = '[REDACTED]';

const CLOSING = `## Before you continue

This file is a summary written when the session was handed off, and the
repository may have changed since. Check the working tree (\`git status\`,
\`git diff\`) before trusting anything above, then continue the task.
`;

const TRUNCATED = '\n\n[The rest of this document was cut to fit the size limit.]\n\n';

/** The output of `git status --short` and `git diff --stat` in the session's repository. */
export interface HandoffGitState {
  status: string;
  diffStat: string;
}

export interface HandoffDocumentInput {
  session: HandoffSession;
  /** Omitted when the directory is not a git repository or git could not be run. */
  git?: HandoffGitState | undefined;
  /** ISO timestamp recorded in the document's header. */
  writtenAt: string;
  maxBytes?: number | undefined;
}

export interface HandoffDocument {
  /** The masked document, at most `maxBytes` long. */
  text: string;
  /** How many values were masked in it. */
  maskedCount: number;
}

// A fenced block whose fence is longer than any run of backticks in `text`, so
// quoted text cannot close it.
function fenced(text: string): string {
  const longest = Math.max(2, ...[...text.matchAll(/`+/g)].map((run) => run[0].length));
  const fence = '`'.repeat(longest + 1);
  return `${fence}\n${text}\n${fence}`;
}

function quotedList(texts: readonly string[]): string {
  return texts.length === 0 ? 'None.' : texts.map(fenced).join('\n\n');
}

function gitSection(git: HandoffGitState | undefined): string {
  if (git === undefined) return 'Git state was not available when this file was written.';
  const report = (command: string, output: string): string =>
    `\`${command}\`:\n\n${output.trim() === '' ? 'No output.' : fenced(output.trimEnd())}`;
  return [report('git status --short', git.status), report('git diff --stat', git.diffStat)].join(
    '\n\n',
  );
}

// Everything but the closing instruction, with `prompts` and `replies` already
// cut down to the turns to quote.
function body(
  input: HandoffDocumentInput,
  prompts: readonly string[],
  replies: readonly string[],
  omitted: number,
): string {
  const { session } = input;
  const source = HANDOFF_AGENTS[session.source].label;
  const open = session.todos.filter((todo) => todo.status !== 'completed');
  const sections = [
    `# Handoff from ${source}`,
    [
      `- Source agent: ${source}`,
      `- Session: ${session.sessionId}`,
      `- Directory: ${session.cwd ?? 'unknown'}`,
      `- Written: ${input.writtenAt}`,
    ].join('\n'),
    '## Original request',
    quotedList(session.prompts.slice(0, 1)),
    '## Recent prompts',
    quotedList(prompts),
    '## Files changed in the session',
    session.filesChanged.length === 0
      ? 'None recorded.'
      : session.filesChanged.map((file) => `- ${file}`).join('\n'),
    '## Git state',
    gitSection(input.git),
    '## Open todos',
    open.length === 0 ? 'None.' : open.map((todo) => `- [${todo.status}] ${todo.text}`).join('\n'),
    `## Last replies from ${source}`,
    quotedList(replies),
  ];
  if (omitted > 0) {
    sections.push(`${String(omitted)} earlier turns were omitted to fit the size limit.`);
  }
  return `${sections.join('\n\n')}\n\n`;
}

// `text` cut to at most `bytes` UTF-8 bytes, never splitting a character.
function cutToBytes(text: string, bytes: number): string {
  const cut = Buffer.from(text, 'utf8').subarray(0, Math.max(0, bytes)).toString('utf8');
  return cut.endsWith('�') ? cut.slice(0, -1) : cut;
}

/**
 * Builds the document another agent reads to continue `session`: where it came
 * from, the first prompt and the most recent ones, the files it changed, the
 * git state, the open todos, the agent's last replies and a closing
 * instruction. The whole document is masked before it is returned. When it is
 * over `maxBytes` the oldest quoted turns are dropped first, and what still
 * does not fit is cut. Throws when the text could not be scanned for secrets.
 */
export function buildHandoffDocument(input: HandoffDocumentInput): HandoffDocument {
  const maxBytes = input.maxBytes ?? HANDOFF_MAX_BYTES;
  const prompts = input.session.prompts.slice(1).slice(-RECENT_PROMPTS);
  const replies = input.session.replies.slice(-LAST_REPLIES);
  let omitted = 0;

  for (;;) {
    const raw = body(input, prompts, replies, omitted);
    const { masked, findings } = scanText(raw);
    if (masked === UNSCANNED) throw new Error('the handoff document could not be masked');
    const text = masked + CLOSING;
    if (Buffer.byteLength(text, 'utf8') <= maxBytes) {
      return { text, maskedCount: findings.length };
    }
    // Oldest first, from whichever list holds more turns.
    const dropFrom = prompts.length >= replies.length ? prompts : replies;
    if (dropFrom.length <= 1 && prompts.length + replies.length <= 1) {
      const room = maxBytes - Buffer.byteLength(TRUNCATED + CLOSING, 'utf8');
      return {
        text: cutToBytes(masked, room) + TRUNCATED + CLOSING,
        maskedCount: findings.length,
      };
    }
    dropFrom.shift();
    omitted += 1;
  }
}
