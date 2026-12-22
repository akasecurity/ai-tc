import { COWORK_GRANTS_ATTRIBUTE } from '@akasecurity/schema';

/**
 * Attribute keys that describe this machine only and never leave it: the
 * scope key (below) and the folders, connectors and tools a Cowork session was
 * granted. Every path that sends a stored or stamped attributes bag strips
 * these through `withoutLocalOnlyAttributes`.
 */
export const LOCAL_ONLY_ATTRIBUTES: readonly string[] = ['scope_key', COWORK_GRANTS_ATTRIBUTE];

/**
 * The local scope key, kept off the wire.
 *
 * A structural producer stamps `attributes.scope_key` on what it records: the
 * canonical repository key (`host/owner/repo`) of the directory the row was
 * recorded in. It exists for a scoped attachment, which compares it against the
 * repositories it covers before a row leaves the machine; the attached gateway's
 * verdict makes that comparison, not this file. It is a fact for THIS machine
 * and for nothing on the far side of the wire.
 *
 * Nothing in the request shapes keeps it local. The attributes member of an
 * audit-event request is an open record (`AttributeBag`; the llm/tool bags carry
 * a catch-all), so the outbound parse passes an unknown key straight through
 * and the receiving side stores whatever arrived. Stripping it is therefore the
 * forward paths' job, at the two choke points every structural body passes:
 * `reKeyForForward` on the live path, and the history drain's
 * `rebuildAuditEvent`. A capture needs no strip: its key travels beside the
 * event on the capture record, never on the event itself.
 *
 * Stripped in EVERY attachment mode, not only a scoped one. Producers stamp
 * regardless of mode, so a machine attachment that skipped this would start
 * sending a member it never sent before.
 */

/**
 * `event` without any `LOCAL_ONLY_ATTRIBUTES` member in `attributes`.
 *
 * NON-MUTATING. The caller's object is still what the local store holds and
 * what gets stamped delivered, so this returns a copy whenever it changes
 * anything. When there is nothing to strip it returns the input itself,
 * untouched, which is what keeps an unstamped row byte-identical. That covers
 * an empty bag a producer wrote (`attributes: {}`) too.
 *
 * When the removed keys were the bag's ONLY members, the bag goes too rather than leaving
 * `attributes: {}` behind. A producer that stamps a bare row (an
 * attribute-less session stub) must forward exactly what it forwarded before
 * it stamped.
 *
 * Any value under the name is dropped, string or not. It is the member that is
 * local, not a well-formed value of it.
 */
export function withoutLocalOnlyAttributes<
  T extends { attributes?: Record<string, unknown> | undefined },
>(event: T): T {
  const attributes = event.attributes;
  if (attributes == null || !LOCAL_ONLY_ATTRIBUTES.some((key) => Object.hasOwn(attributes, key))) {
    return event;
  }
  const rest: Record<string, unknown> = Object.fromEntries(
    Object.entries(attributes).filter(([key]) => !LOCAL_ONLY_ATTRIBUTES.includes(key)),
  );
  if (Object.keys(rest).length > 0) return { ...event, attributes: rest };
  const bare = { ...event };
  delete bare.attributes;
  return bare;
}
