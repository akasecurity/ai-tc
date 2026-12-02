// Node environment on purpose: the values are read from theme.css itself, so a
// literal restated here could not move with the theme.
import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

type Rgb = [number, number, number];

function rgb(hex: string): Rgb {
  return [1, 3, 5].map((i) => Number.parseInt(hex.slice(i, i + 2), 16)) as Rgb;
}

/** WCAG 2.x relative luminance, then the ratio built from it. */
function contrast(a: Rgb, b: Rgb): number {
  const luminance = (c: Rgb): number => {
    const [r, g, bl] = c.map((v) => {
      const x = v / 255;
      return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4;
    }) as Rgb;
    return 0.2126 * r + 0.7152 * g + 0.0722 * bl;
  };
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

const THEME_CSS = readFileSync(
  new URL('../../../../ui-kit/src/styles/theme.css', import.meta.url),
  'utf8',
);
const DARK_AT = THEME_CSS.indexOf('[data-theme=');
const BLOCKS = { light: THEME_CSS.slice(0, DARK_AT), dark: THEME_CSS.slice(DARK_AT) } as const;

function hexOf(block: string, token: string): Rgb {
  const hex = new RegExp(`${token}:\\s*(#[0-9a-fA-F]{6})`).exec(block)?.[1];
  // Thrown rather than asserted: a token not found would be measured as black.
  if (hex === undefined) throw new Error(`${token} is not defined in this theme block`);
  return rgb(hex);
}

const HARNESSES = ['claudecode', 'codex'] as const;
const THEMES = ['light', 'dark'] as const;
const AA_NORMAL_TEXT = 4.5;

const ON_BG = ['text', 'muted', 'accent', 'ok', 'err'] as const;
const ON_USER = ['text', 'muted'] as const;
const ON_DIFF = ['add', 'del'] as const;
const ON_SOURCE_BG = [
  '--color-text-2',
  '--color-text-3',
  '--color-primary',
  '--color-ok-ink',
  '--color-sev-critical-ink',
] as const;
const FOCUS_OUTLINE = 3;

describe('the source themes keep their text legible', () => {
  it('splits theme.css into two real blocks', () => {
    // A renamed selector sends DARK_AT to -1 and hands both halves the whole
    // file, so every case below would measure light twice and still pass.
    expect(DARK_AT).toBeGreaterThan(0);
    expect(hexOf(BLOCKS.light, '--color-surface')).not.toEqual(
      hexOf(BLOCKS.dark, '--color-surface'),
    );
  });

  it.each(HARNESSES.flatMap((h) => THEMES.map((t) => [h, t] as const)))(
    'holds 4.5:1 for %s in the %s theme',
    (harness, theme) => {
      const block = BLOCKS[theme];
      const tok = (name: string): Rgb => hexOf(block, `--color-src-${harness}-${name}`);
      for (const name of ON_BG) {
        expect(contrast(tok(name), tok('bg')), `${name} on bg`).toBeGreaterThanOrEqual(
          AA_NORMAL_TEXT,
        );
      }
      for (const name of ON_USER) {
        expect(contrast(tok(name), tok('user')), `${name} on user`).toBeGreaterThanOrEqual(
          AA_NORMAL_TEXT,
        );
      }
      for (const name of ON_DIFF) {
        expect(contrast(tok('text'), tok(name)), `text on ${name}`).toBeGreaterThanOrEqual(
          AA_NORMAL_TEXT,
        );
      }
    },
  );

  it.each(HARNESSES.flatMap((h) => THEMES.map((t) => [h, t] as const)))(
    'keeps the app colours drawn on the %s body legible in the %s theme',
    (harness, theme) => {
      const block = BLOCKS[theme];
      const bg = hexOf(block, `--color-src-${harness}-bg`);
      // Notes, the capture note, links and Show more keep the app's own colours.
      for (const token of ON_SOURCE_BG) {
        expect(contrast(hexOf(block, token), bg), token).toBeGreaterThanOrEqual(AA_NORMAL_TEXT);
      }
      expect(contrast(hexOf(block, '--color-primary'), bg), 'focus outline').toBeGreaterThanOrEqual(
        FOCUS_OUTLINE,
      );
    },
  );

  it.each(HARNESSES)('gives %s different colours in light and dark', (harness) => {
    const token = `--color-src-${harness}-bg`;
    expect(hexOf(BLOCKS.light, token)).not.toEqual(hexOf(BLOCKS.dark, token));
  });
});
