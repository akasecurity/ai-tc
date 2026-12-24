// How a skill names the scripts of the plugin. What the host tells the model about
// a skill, and what its shell has set, is recorded in test/fixtures/hooks/host-answers.md.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

const PLUGIN_DIR = fileURLToPath(new URL('..', import.meta.url));
const SKILLS_DIR = join(PLUGIN_DIR, 'skills');

/** Stands for the plugin's folder. The slash keeps an unreplaced one off the project's folder. */
const ROOT = '/<plugin-root>';

const NOTE = `In the commands below, \`${ROOT}\` stands for the absolute path of this plugin's
folder: the absolute path of this \`SKILL.md\`, as Codex gave it to you, without
\`/skills/<name>/SKILL.md\` at its end. Write that path in place of \`${ROOT}\`;
this shell has no variable for it. Do not search for the folder: another version of
the plugin may be installed beside it.
`;

// One folder per skill. A file the system leaves in there is not a skill.
const names = readdirSync(SKILLS_DIR, { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .map((entry) => entry.name);
const read = (name: string): string => readFileSync(join(SKILLS_DIR, name, 'SKILL.md'), 'utf8');

describe('the commands of the skills', () => {
  it('finds the skills', () => {
    expect(names).toContain('setup');
    expect(names.length).toBeGreaterThan(1);
  });

  it.each(names)('%s says what the plugin folder is, before its first command', (name) => {
    const [before = '', ...rest] = read(name).split('```bash\n');
    expect(rest).not.toEqual([]);
    expect(before).toContain(`\n${NOTE}\n`);
  });

  it.each(names)('%s starts every script from that folder', (name) => {
    const paths = [...read(name).matchAll(/\bnode\s+("[^"\n]*"|\S+)/g)].map(
      (match) => match[1] ?? '',
    );
    expect(paths).not.toEqual([]);
    const wrong = paths.filter(
      (path) =>
        !path.startsWith(`"${ROOT}/scripts/`) ||
        !existsSync(join(PLUGIN_DIR, path.slice(ROOT.length + 1, -1))),
    );
    expect(wrong).toEqual([]);
  });

  it.each(names)('%s relies on no variable for the folder', (name) => {
    expect(read(name)).not.toMatch(/\$\{?\w*PLUGIN_ROOT|\$env:\w*PLUGIN_ROOT/i);
  });
});
