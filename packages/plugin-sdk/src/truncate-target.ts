/** The longest masked tool-call target a reconciler stores, in UTF-16 code units, before the `…` marker. */
export const MAX_TARGET_LEN = 500;

/**
 * The most of a tool-call target a reconciler scans for masking and findings,
 * in UTF-16 code units. Only the first {@link MAX_TARGET_LEN} characters of the
 * masked value are stored, so the rest is scanned only for its findings, and
 * this bounds what that costs on one long target.
 */
export const TARGET_SCAN_MAX_CHARS = 65_536;

/**
 * Caps a masked tool-call target at `MAX_TARGET_LEN` and appends `…` when it cut.
 *
 * Callers mask first and cap second, so a secret straddling the cap is redacted whole
 * rather than leaving an unmasked prefix. The cap never splits a surrogate pair: a lone
 * half serialises to a JSON escape the control plane cannot convert to text, and one
 * such event fails the whole batch it travels in.
 */
export function truncateTarget(s: string): string {
  if (s.length <= MAX_TARGET_LEN) return s;
  const last = s.charCodeAt(MAX_TARGET_LEN - 1);
  const end = last >= 0xd800 && last <= 0xdbff ? MAX_TARGET_LEN - 1 : MAX_TARGET_LEN;
  return `${s.slice(0, end)}…`;
}
