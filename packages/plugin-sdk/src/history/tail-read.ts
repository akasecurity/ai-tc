// Incremental byte-offset reader for append-only JSONL logs. A pass consumes
// only the bytes appended since the stored offset, and only up to the last
// newline: a half-written final line is left for the next pass. A file smaller
// than the stored offset was replaced, so the read restarts from 0.
import { closeSync, fstatSync, openSync, readSync } from 'node:fs';

// Result of reading a transcript's new tail.
export interface TailRead {
  // The newly-consumed chunk (complete lines only). Empty when nothing new — or only
  // a half-written final line — is available.
  chunk: string;
  // The byte offset one past the last COMPLETE line — persist this as the next start.
  nextOffset: number;
  // Where the chunk starts: the stored offset, or 0 when the file shrank below it.
  from: number;
}

// Read the new tail of `transcriptPath` starting at `startOffset`, consuming up to
// (and including) the LAST NEWLINE only. Returns the consumed chunk and the advanced
// offset. Handles truncation/rotation by resetting to 0 when the file shrank below
// the stored offset. Fully fail-open: an unreadable/missing file yields an empty
// chunk and the unchanged offset (nothing consumed), so the next pass retries.
//
// Positioned reads on an open fd, never a whole-file read: a long session's
// transcript keeps growing, and the reconcile worker only ever needs the bytes
// after the stored offset, so per-pass memory is proportional to the NEW tail
// (the full file is read only after a rotation reset the offset to 0). Sizing
// from fstat on the same fd also keeps the size and the reads on one file even
// if the path is swapped between them.
export function readTail(transcriptPath: string, startOffset: number): TailRead {
  let fd: number;
  try {
    fd = openSync(transcriptPath, 'r');
  } catch {
    return { chunk: '', nextOffset: startOffset, from: startOffset };
  }
  try {
    const size = fstatSync(fd).size;

    // Truncated/rotated: the file is smaller than where we left off → re-read from 0.
    // Idempotent writes (UPSERT-max / INSERT OR IGNORE) make the re-read a no-op.
    const from = size < startOffset ? 0 : startOffset;
    if (from >= size) return { chunk: '', nextOffset: from, from }; // nothing new

    // Read ONLY the appended bytes, looping because a positioned read may
    // return short. A zero-byte read before the expected end (file shrank
    // mid-pass) just means we work with what arrived — the newline cut below
    // still guarantees only complete lines are consumed.
    const length = size - from;
    const buf = Buffer.allocUnsafe(length);
    let filled = 0;
    while (filled < length) {
      const bytesRead = readSync(fd, buf, filled, length - filled, from + filled);
      if (bytesRead === 0) break;
      filled += bytesRead;
    }

    // Cut at the last newline so a half-written final line is left for the
    // next pass. `lastIndexOf` is byte-accurate (\n is 0x0A, never a UTF-8
    // continuation byte), so the offset math stays exact for multibyte
    // content. No newline in the slice → only an incomplete line so far;
    // consume none.
    const slice = buf.subarray(0, filled);
    const lastNl = slice.lastIndexOf(0x0a);
    if (lastNl === -1) return { chunk: '', nextOffset: from, from };

    const consumedBytes = lastNl + 1; // include the newline
    const chunk = slice.subarray(0, consumedBytes).toString('utf8');
    return { chunk, nextOffset: from + consumedBytes, from };
  } catch {
    return { chunk: '', nextOffset: startOffset, from: startOffset };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // fd already invalid — nothing to release.
    }
  }
}
