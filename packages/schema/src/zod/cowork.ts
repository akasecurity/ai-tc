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

/** Why a Cowork import run imported nothing. */
export const CoworkSkipReason = z.enum(['no-cowork', 'locked', 'throttled', 'disabled', 'error']);
export type CoworkSkipReason = z.infer<typeof CoworkSkipReason>;

/**
 * The outcome of the last scheduled Cowork import, as its marker file under the
 * AKA data directory records it: when it ran, and either what it imported or
 * why it imported nothing.
 */
export const CoworkLastRun = z.discriminatedUnion('status', [
  z.object({
    status: z.literal('imported'),
    at: z.iso.datetime(),
    sessions: z.number().int().nonnegative(),
    findings: z.number().int().nonnegative(),
  }),
  z.object({
    status: z.literal('skipped'),
    at: z.iso.datetime(),
    reason: CoworkSkipReason,
    /** Set when the run found its job obsolete and could not remove it. */
    jobRemovalFailed: z.literal(true).optional(),
  }),
]);
export type CoworkLastRun = z.infer<typeof CoworkLastRun>;

/**
 * The last run as the dashboard reads it: the run, 'unreadable' when its marker
 * exists but cannot be read or parsed, or null before the first run.
 */
export const CoworkLastRunRecord = z.union([CoworkLastRun, z.literal('unreadable')]).nullable();
export type CoworkLastRunRecord = z.infer<typeof CoworkLastRunRecord>;
