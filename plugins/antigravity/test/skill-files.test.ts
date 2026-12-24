// What the host reads of a skill, and what it can find from it. The limits are
// recorded in test/fixtures/hooks/host-answers.md.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import plugin from '../plugin.json' with { type: 'json' };
import { linkedSetupFiles } from './helpers/setup-skill.ts';

const PLUGIN_ROOT = fileURLToPath(new URL('..', import.meta.url));
const SKILLS_DIR = join(PLUGIN_ROOT, 'skills');

/** The host drops the body of a SKILL.md after this many bytes. */
const SKILL_BODY_MAX_BYTES = 24_000;
/** One read of the host's file tool returns at most this much of a file. */
const FILE_READ_MAX_BYTES = 46_080;
const FILE_READ_MAX_LINES = 800;

/** Where `agy plugin install` puts a plugin, below the home folder. */
const INSTALL_FOLDER = '.gemini/config/plugins/';
const ROOT_VARIABLE = /\$\{PLUGIN_ROOT[^}]*\}/g;

const files = readdirSync(SKILLS_DIR, { recursive: true, withFileTypes: true })
  .filter((entry) => entry.isFile())
  .map((entry) => relative(SKILLS_DIR, join(entry.parentPath, entry.name)).split(sep).join('/'));
const skillFiles = files.filter((file) => file.endsWith('/SKILL.md'));
const otherFiles = files.filter((file) => !file.endsWith('/SKILL.md'));
const read = (file: string): string => readFileSync(join(SKILLS_DIR, file), 'utf8');

/** The text after the frontmatter, which is what the host counts. */
const bodyOf = (text: string): string => text.replace(/^---\n[\s\S]*?\n---\n/, '');

describe('the size of the skill files', () => {
  it('finds the skills and the files beside them', () => {
    expect(skillFiles).toContain('setup/SKILL.md');
    expect(otherFiles.length).toBeGreaterThan(0);
  });

  it.each(skillFiles)('%s is loaded whole', (file) => {
    expect(Buffer.byteLength(bodyOf(read(file)))).toBeLessThanOrEqual(SKILL_BODY_MAX_BYTES);
  });

  it.each(otherFiles)('%s fits in one read', (file) => {
    const text = read(file);
    expect(Buffer.byteLength(text)).toBeLessThanOrEqual(FILE_READ_MAX_BYTES);
    expect(text.split('\n').length).toBeLessThanOrEqual(FILE_READ_MAX_LINES);
  });
});

describe('the files of the setup skill', () => {
  it('links every file beside SKILL.md, and only files that are there', () => {
    const beside = otherFiles
      .filter((file) => file.startsWith('setup/'))
      .map((file) => file.slice('setup/'.length));
    expect(linkedSetupFiles().sort()).toEqual(beside.sort());
  });
});

describe('the commands of the setup skill', () => {
  // The host does not set PLUGIN_ROOT in the shell the model uses, so a bare
  // "${PLUGIN_ROOT}/scripts/x.js" is "/scripts/x.js" there. The hooks fall back to
  // the default install folder, and the skill has to name the same one.
  const roots = new Set(readFileSync(join(PLUGIN_ROOT, 'hooks.json'), 'utf8').match(ROOT_VARIABLE));
  const [root = ''] = roots;
  const texts = files.filter((file) => file.startsWith('setup/'));

  it('finds one install folder in hooks.json, named after the plugin', () => {
    expect([...roots]).toEqual([`\${PLUGIN_ROOT:-$HOME/${INSTALL_FOLDER}${plugin.name}}`]);
  });

  it.each(texts)('%s starts every script from that folder', (file) => {
    const text = read(file);
    // Every quoted path that uses the variable, and whatever node is started with.
    const paths = [
      ...[...text.matchAll(/"([^"\n]*PLUGIN_ROOT[^"\n]*)"/g)].map((match) => match[1] ?? ''),
      ...[...text.matchAll(/\bnode "?([^\s"]+)/g)].map((match) => match[1] ?? ''),
    ];
    const wrong = paths.filter(
      (path) =>
        !path.startsWith(`${root}/`) || !existsSync(join(PLUGIN_ROOT, path.slice(root.length))),
    );
    expect(wrong).toEqual([]);
  });

  it('finds scripts to check', () => {
    expect(texts.map(read).join('\n')).toContain(`node "${root}/scripts/onboard.js"`);
  });

  it.each(texts)('%s names no other install folder in its text', (file) => {
    const named = [...read(file).matchAll(/\.gemini\/config\/plugins\/([\w-]*)/g)].map(
      (match) => match[1],
    );
    expect(named.filter((name) => name !== plugin.name)).toEqual([]);
  });
});
