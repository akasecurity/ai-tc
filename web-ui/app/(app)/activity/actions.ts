'use server';

import { transcriptMask } from '@akasecurity/local-ops';
import {
  type TranscriptAbsence,
  type TranscriptPage,
  TranscriptPageQuery,
  TranscriptTextQuery,
} from '@akasecurity/schema';

import { db } from '../../lib/db';

// Both are reads: neither revalidates, and each answers null for a malformed
// body, a row the store does not hold and a failed read.

/** One page of a session's transcript, masked. */
export async function loadTranscriptPage(raw: unknown): Promise<TranscriptPage | null> {
  try {
    const parsed = TranscriptPageQuery.safeParse(raw);
    if (!parsed.success) return null;
    const { sessionId, cursor } = parsed.data;
    return await db().transcripts.getTranscript(sessionId, { cursor }, transcriptMask);
  } catch {
    return null;
  }
}

/** The whole text of one part of a session, masked. */
export async function loadTranscriptText(
  raw: unknown,
): Promise<{ text: string | null; absence: TranscriptAbsence | null } | null> {
  try {
    const parsed = TranscriptTextQuery.safeParse(raw);
    if (!parsed.success) return null;
    const { sessionId, eventId, textIndex } = parsed.data;
    return await db().transcripts.getEventText(sessionId, eventId, transcriptMask, textIndex);
  } catch {
    return null;
  }
}
