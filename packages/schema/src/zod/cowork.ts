import * as z from 'zod';

/**
 * What a Claude Desktop Cowork session was granted, as read from its on-disk
 * session record. Carries scope (folders, connectors, egress domains) and
 * session configuration only, never account identity.
 *
 * Strict: a key this shape does not name is rejected rather than stored, so
 * account details cannot ride along. No `.meta({ id })`: it is embedded in
 * ActivitySession and stored as an event attribute, not an API component.
 */
export const CoworkGrants = z
  .object({
    /** Folders the user selected for the session (`userSelectedFolders`). */
    folders: z.array(z.string()),
    connectors: z.array(z.object({ name: z.string(), url: z.string().optional() })),
    /** Domains the session may reach (`egressAllowedDomains`). */
    allowedDomains: z.array(z.string()),
    model: z.string().optional(),
    title: z.string().optional(),
    permissionMode: z.string().optional(),
    tools: z.array(z.string()),
    mcpServers: z.array(z.string()),
    plugins: z.array(z.string()),
    /** When the grants were last read from the session record. */
    observedAt: z.iso.datetime(),
  })
  .strict();
export type CoworkGrants = z.infer<typeof CoworkGrants>;

/** Event attribute key under which a session's CoworkGrants are stored. */
export const COWORK_GRANTS_ATTRIBUTE = 'cowork_grants';
