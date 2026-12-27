import type { HandoffDocument, HandoffGitState, HandoffSession } from '@akasecurity/schema';

import { scanText } from '../mask.ts';
import { HANDOFF_AGENTS } from './agents.ts';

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

/** The smallest size a handoff document can be cut to: the cut notice and the closing instruction. */
export const HANDOFF_MIN_BYTES = Buffer.byteLength(TRUNCATED + CLOSING, 'utf8');

export interface HandoffDocumentInput {
  session: HandoffSession;
  /** Omitted when the directory is not a git repository or git could not be run. */
  git?: HandoffGitState | undefined;
  /** ISO timestamp recorded in the document's header. */
  writtenAt: string;
  maxBytes?: number | undefined;
}

// A fenced block whose fence is longer than any run of backticks in `text`, so
// quoted text cannot close it.
function fenced(text: string): string {
  const longest = Math.max(2, ...[...text.matchAll(/`+/g)].map((run) => run[0].length));
  const fence = '`'.repeat(longest + 1);
  return `${fence}\n${text}\n${fence}`;
}

// `text` on one line, so a value written into a list item or a header field
// cannot start a line of its own.
function oneLine(text: string): string {
  return text.replace(/\s*[\r\n\u2028\u2029]+\s*/g, ' ').trim();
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
      `- Session: ${oneLine(session.sessionId)}`,
      `- Directory: ${oneLine(session.cwd ?? 'unknown')}`,
      `- Written: ${input.writtenAt}`,
    ].join('\n'),
    '## Original request',
    quotedList(session.prompts.slice(0, 1)),
    '## Recent prompts',
    quotedList(prompts),
    '## Files changed in the session',
    session.filesChanged.length === 0
      ? 'None recorded.'
      : session.filesChanged.map((file) => `- ${oneLine(file)}`).join('\n'),
    '## Git state',
    gitSection(input.git),
    '## Open todos',
    open.length === 0
      ? 'None.'
      : open.map((todo) => `- [${oneLine(todo.status)}] ${oneLine(todo.text)}`).join('\n'),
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
  const encoded = Buffer.from(text, 'utf8');
  let end = Math.min(encoded.length, Math.max(0, bytes));
  // A continuation byte at the cut belongs to a character that starts before it.
  while (end > 0 && end < encoded.length && ((encoded[end] ?? 0) & 0xc0) === 0x80) end -= 1;
  return encoded.subarray(0, end).toString('utf8');
}

// The start of `raw` that, once masked, is at most `room` bytes long, with the
// number of values masked in it. The cut never falls inside a value `findings`
// located in the whole text, so no part of one is left unmasked.
function cutBody(
  raw: string,
  findings: readonly { span: { start: number; end: number } }[],
  room: number,
): { masked: string; maskedCount: number } {
  let budget = room;
  for (;;) {
    let kept = cutToBytes(raw, budget);
    for (let moved = true; moved;) {
      moved = false;
      for (const { span } of findings) {
        if (span.start < kept.length && kept.length < span.end) {
          kept = kept.slice(0, span.start);
          moved = true;
        }
      }
    }
    const scanned = scanText(kept);
    if (scanned.masked === UNSCANNED) throw new Error('the handoff document could not be masked');
    const over = Buffer.byteLength(scanned.masked, 'utf8') - room;
    if (over <= 0) return { masked: scanned.masked, maskedCount: scanned.findings.length };
    budget = Buffer.byteLength(kept, 'utf8') - over;
  }
}

/**
 * Builds the document another agent reads to continue `session`: where it came
 * from, the first prompt and the most recent ones, the files it changed, the
 * git state, the open todos, the agent's last replies and a closing
 * instruction. The whole document is masked before it is returned. When it is
 * over `maxBytes` the oldest quoted turns are dropped first, and what still
 * does not fit is cut; `maskedCount` counts what the returned text holds. Throws when the text could not be scanned for secrets,
 * and when `maxBytes` is below `HANDOFF_MIN_BYTES`.
 */
export function buildHandoffDocument(input: HandoffDocumentInput): HandoffDocument {
  const maxBytes = input.maxBytes ?? HANDOFF_MAX_BYTES;
  if (maxBytes < HANDOFF_MIN_BYTES) {
    throw new RangeError(
      `a handoff document cannot be cut below ${String(HANDOFF_MIN_BYTES)} bytes`,
    );
  }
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
      const cut = cutBody(raw, findings, maxBytes - HANDOFF_MIN_BYTES);
      return { text: cut.masked + TRUNCATED + CLOSING, maskedCount: cut.maskedCount };
    }
    dropFrom.shift();
    omitted += 1;
  }
}
