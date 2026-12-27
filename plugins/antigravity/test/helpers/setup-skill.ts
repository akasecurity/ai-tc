import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const SETUP_DIR = new URL('../../skills/setup/', import.meta.url);

/** One file of the setup skill, by its path inside the skill's folder. */
export function readSetupFile(name: string): string {
  return readFileSync(fileURLToPath(new URL(name, SETUP_DIR)), 'utf8');
}

/** The files SKILL.md links to, each once, in the order of their first link. */
export function linkedSetupFiles(skillMd: string = readSetupFile('SKILL.md')): string[] {
  const links = [...skillMd.matchAll(/\]\((references\/[^)#]+)\)/g)].map((match) => match[1] ?? '');
  return [...new Set(links)];
}

/** SKILL.md followed by the files it links to: every text the setup skill can show. */
export function readSetupSkill(): string {
  return ['SKILL.md', ...linkedSetupFiles()].map(readSetupFile).join('\n');
}
