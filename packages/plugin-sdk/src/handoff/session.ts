export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/** The parsed records of a newline-delimited JSON file; a malformed line is skipped. */
export function* jsonLines(jsonl: string): Generator<Record<string, unknown>> {
  for (const line of jsonl.split('\n')) {
    const trimmed = line.trim();
    if (trimmed === '') continue;
    try {
      const record: unknown = JSON.parse(trimmed);
      if (isRecord(record)) yield record;
    } catch {
      // A truncated or partial line is not a record.
    }
  }
}

export function nonEmptyString(value: unknown): string | undefined {
  return typeof value === 'string' && value !== '' ? value : undefined;
}
