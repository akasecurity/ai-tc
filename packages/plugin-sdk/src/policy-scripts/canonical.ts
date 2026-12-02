/**
 * Serializes a JSON value with object keys sorted at every depth and no whitespace, so two parties
 * holding the same value produce the same bytes. Throws a `TypeError` for anything `JSON.stringify`
 * would drop or coerce.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(`canonicalJson cannot encode the number ${String(value)}`);
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item: unknown) => canonicalJson(item)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const entries = Object.keys(value)
      .sort()
      .map((key) => {
        const field: unknown = (value as Record<string, unknown>)[key];
        return `${JSON.stringify(key)}:${canonicalJson(field)}`;
      });
    return `{${entries.join(',')}}`;
  }
  throw new TypeError(`canonicalJson cannot encode a value of type ${typeof value}`);
}
