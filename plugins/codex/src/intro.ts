/**
 * Setup-intro card — the first screen of the aka-setup wizard (the onboarding
 * mock). Invoked by the wizard as:
 *
 *   node scripts/intro.js <path-to-.codex-plugin/plugin.json> [--session <id>]
 *
 * The wizard passes the manifest path, below the same plugin folder as this script.
 * Factual fields — version, repository, publisher — are read from that
 * manifest so the card never drifts from the actually-installed plugin; the
 * descriptive copy (display name, tagline, "what it adds") is product wording
 * supplied here. Rendering lives in ./render so it unit-tests without touching
 * the filesystem.
 *
 * Fail-open: an unreadable/old manifest still prints the card with the product
 * copy and blank/placeholder facts — onboarding should never show a stack trace.
 *
 * The card also says when the plugin's hooks are not running in the Codex session
 * `--session` names, or when that could not be checked (see ./hook-trust).
 */
import { readFileSync } from 'node:fs';

import { loadConfig } from '@akasecurity/plugin-sdk';

import { hookNotice, hookState, sessionArg } from './hook-trust.ts';
import { fenced, show } from './present.ts';
import { renderSetupIntro } from './render.ts';

// Product copy. Not in the manifest because it's marketing wording, not a fact
// about the installed build — the values below ARE read from the manifest.
const NAME = 'AKA Security';
const TAGLINE = 'Agent Harness Security for Codex CLI.';
const ADDS = 'Secures your local environment to prevent secret leakage and vulnerabilities.';

type Fields = Record<string, unknown>;

// The manifest is read as it is on disk: a field of another type counts as missing.
const text = (value: unknown): string => (typeof value === 'string' ? value : '');
const fields = (value: unknown): Fields =>
  typeof value === 'object' && value !== null ? (value as Fields) : {};

// "https://github.com/org/repo/tree/main/..." → "github.com/org/repo", the
// compact form the mock shows. Falls back to the raw value if it isn't a URL.
function repoLabel(homepage: string): string {
  const stripped = homepage.replace(/^https?:\/\//, '');
  const parts = stripped.split('/');
  return parts.length >= 3 ? parts.slice(0, 3).join('/') : stripped;
}

const manifestPath = process.argv[2];

let manifest: Fields = {};
try {
  manifest = fields(JSON.parse(readFileSync(manifestPath ?? '', 'utf8')));
} catch {
  // Keep manifest empty; the card renders with product copy + blank facts.
}
const listing = fields(manifest.interface);

let notice = '';
try {
  const found = hookNotice(hookState(loadConfig().dataDir, sessionArg(process.argv)));
  if (found !== undefined) notice = `\n\n${found}`;
} catch {
  // The card is worth showing without it.
}

const card = renderSetupIntro({
  name: NAME,
  tagline: TAGLINE,
  repository: repoLabel(text(manifest.homepage) || text(listing.websiteUrl)),
  version: text(manifest.version),
  publisher:
    text(manifest.author) || text(fields(manifest.author).name) || text(listing.developerName),
  adds: ADDS,
});

// A SHOW region, so the wizard relays the card and the notice.
process.stdout.write(show(fenced(card + notice)));

// Match the other adapter scripts (query.js, onboard.js) which hard-exit on
// completion so no stray handle can keep the process alive.
process.exit(0);
