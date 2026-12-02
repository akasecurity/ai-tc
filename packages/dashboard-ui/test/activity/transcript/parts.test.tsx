// @vitest-environment jsdom
import type { TranscriptPart } from '@akasecurity/schema';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  Fold,
  foldText,
  PartText,
  type ReadWhole,
  useWholeText,
  type WholeTextAnswer,
  WholeTextDialog,
  type WholeTextTarget,
} from '../../../src/activity/transcript/parts.tsx';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
} from '../../helpers/react-root.ts';
import { buttonNamed, buttons, hasButton, part } from './fixtures.ts';

let mounted: MountedRoot;
let unmounted: boolean;

beforeEach(() => {
  mounted = mountRoot();
  unmounted = false;
});

afterEach(() => {
  if (!unmounted) unmountMountedRoot(mounted);
});

function click(el: HTMLElement): void {
  act(() => {
    el.focus();
    el.click();
  });
}

function draw(over: Partial<TranscriptPart>, onReadWhole: ReadWhole = () => undefined): void {
  renderRoot(mounted.root, <PartText part={part(over)} locale="en-US" onReadWhole={onReadWhole} />);
}
const shown = () => mounted.host.querySelector('pre')?.textContent ?? null;

describe('foldText', () => {
  it('keeps a short text whole', () => {
    expect(foldText('a\nb')).toBe('a\nb');
    expect(foldText('x'.repeat(1200))).toHaveLength(1200);
  });

  it('keeps twelve lines, and a last newline does not count as a thirteenth', () => {
    const twelve = Array.from({ length: 12 }, (_, i) => `line ${String(i)}`).join('\n');
    expect(foldText(twelve)).toBe(twelve);
    expect(foldText(`${twelve}\n`)).toBe(`${twelve}\n`);
    expect(foldText(`${twelve}\nline 12`)).toBe(twelve);
  });

  it('stops at 1,200 characters and does not halve a surrogate pair', () => {
    expect(foldText('x'.repeat(1201))).toHaveLength(1200);
    expect(foldText(`${'x'.repeat(1199)}\u{1F600}tail`)).toBe('x'.repeat(1199));
  });
});

describe('PartText', () => {
  it('shows recorded markup as text', () => {
    draw({ text: '<img src=x onerror=alert(1)>' });
    expect(mounted.host.innerHTML).toContain('&lt;img');
    expect(mounted.host.querySelector('img')).toBeNull();
  });

  it('folds an 830 KB single line and keeps its first 1,200 characters', () => {
    const text = `start ${'x'.repeat(830 * 1024)}`;
    draw({ text });
    expect(shown()).toBe(text.slice(0, 1200));
    expect(mounted.host.innerHTML.length).toBeLessThan(4000);

    const more = buttonNamed(mounted.host, 'Show more');
    expect(more.getAttribute('aria-expanded')).toBe('false');
    click(more);
    expect(more.getAttribute('aria-expanded')).toBe('true');
    expect(shown()).toBe(text);
    for (const el of mounted.host.querySelectorAll('*')) {
      for (const { value } of el.attributes) expect(value.length).toBeLessThan(1000);
    }

    click(more);
    expect(shown()).toBe(text.slice(0, 1200));
  });

  it('offers nothing to expand on a short text', () => {
    draw({ text: 'short' });
    expect(buttons(mounted.host)).toEqual([]);
  });

  it('offers the whole of a cut text by its own event id and index, with its length in the locale', () => {
    const asked: WholeTextTarget[] = [];
    draw({ eventId: 'row-9', textIndex: 1, text: 'start', truncatedFrom: 850_000 }, (target) => {
      asked.push(target);
      return undefined;
    });
    click(buttonNamed(mounted.host, 'Show whole text (850,000 characters)'));
    expect(asked).toEqual([{ eventId: 'row-9', textIndex: 1 }]);

    renderRoot(
      mounted.root,
      <PartText
        part={part({ truncatedFrom: 850_000 })}
        locale="de-DE"
        onReadWhole={() => undefined}
      />,
    );
    buttonNamed(mounted.host, 'Show whole text (850.000 characters)');
  });

  it('says an expired body is expired', () => {
    draw({ text: null, absence: 'expired' });
    expect(mounted.host.textContent).toBe('Body expired');
  });

  it('says a text that is kept elsewhere is not kept here', () => {
    draw({ text: null, absence: 'not_held' });
    expect(mounted.host.textContent).toBe('Text is not kept here');
  });

  it.each([
    ['a text that was not recorded', { text: null, absence: 'not_recorded' }],
    ['a text with no reason for its absence', { text: null, absence: null }],
    ['an empty text', { text: '' }],
    ['a blank text', { text: ' \n\t ' }],
  ] as const)('draws nothing for %s', (_, over) => {
    draw(over);
    expect(mounted.host.innerHTML).toBe('');
  });

  it('keeps the way to the rest of a text whose start is blank', () => {
    draw({ text: '   ', truncatedFrom: 9000 });
    buttonNamed(mounted.host, 'Show whole text (9,000 characters)');
  });

  it('keeps the signs of a patch as text', () => {
    const text = '@@ -1,2 +1,2 @@\n same\n-old\n+new\n';
    draw({ format: 'patch', text });
    expect(shown()?.trimEnd()).toBe(text.trimEnd());
    const kinds = [...mounted.host.querySelectorAll('[data-diff]')].map((el) => [
      el.getAttribute('data-diff'),
      el.textContent.trimEnd(),
    ]);
    expect(kinds).toContainEqual(['add', '+new']);
    expect(kinds).toContainEqual(['del', '-old']);
    expect(kinds).toContainEqual(['context', ' same']);
  });

  it('folds a long patch and reads each shown line as the whole patch does', () => {
    const head = ['@@ -1 +1 @@', ...Array.from({ length: 10 }, (_, i) => `+a${String(i)}`)];
    const text = [...head, '--- a/second', '+++ b/second', '@@ -1 +1 @@', '+end'].join('\n');
    draw({ format: 'patch', text });
    const rows = () => [...mounted.host.querySelectorAll('[data-diff]')];
    expect(rows()).toHaveLength(12);
    expect(rows()[11]?.getAttribute('data-diff')).toBe('meta');

    click(buttonNamed(mounted.host, 'Show more'));
    expect(shown()?.trimEnd()).toBe(text);
  });

  it('folds a patch of one very long line', () => {
    const text = `@@ -1 +1 @@\n+${'x'.repeat(50_000)}`;
    draw({ format: 'patch', text });
    expect(shown()?.trimEnd()).toBe(text.slice(0, 1200));
  });
});

describe('Fold', () => {
  it('starts folded and expands', () => {
    renderRoot(
      mounted.root,
      <Fold label="Recorded text">
        <p>inside</p>
      </Fold>,
    );
    const button = buttonNamed(mounted.host, 'Recorded text');
    expect(button.getAttribute('aria-expanded')).toBe('false');
    expect(mounted.host.textContent).not.toContain('inside');
    click(button);
    expect(button.getAttribute('aria-expanded')).toBe('true');
    expect(mounted.host.textContent).toContain('inside');
  });
});

describe('the whole-text dialog', () => {
  interface Call {
    id: string;
    textIndex: number;
    resolve: (answer: WholeTextAnswer | null) => void;
    reject: (error: Error) => void;
  }
  let calls: Call[];

  const readWhole = vi.fn(({ eventId: id, textIndex }: WholeTextTarget) => {
    return new Promise<WholeTextAnswer | null>((resolve, reject) => {
      calls.push({ id, textIndex, resolve, reject });
    });
  });

  function Host() {
    const whole = useWholeText(readWhole);
    return (
      <>
        <button
          onClick={(event) => {
            whole.open({ eventId: 'row-a', textIndex: 1 }, event.currentTarget);
          }}
        >
          a
        </button>
        <button
          onClick={(event) => {
            whole.open({ eventId: 'row-b', textIndex: 0 }, event.currentTarget);
          }}
        >
          b
        </button>
        <WholeTextDialog whole={whole} />
      </>
    );
  }

  beforeEach(() => {
    calls = [];
    readWhole.mockClear();
    renderRoot(mounted.root, <Host />);
  });

  const dialog = () => document.querySelector<HTMLElement>('[role="dialog"]');
  const openDialog = (): HTMLElement => {
    const el = dialog();
    if (el === null) throw new Error('no dialog');
    return el;
  };
  async function settle(index: number, act_: (call: Call) => void): Promise<void> {
    const call = calls[index];
    if (call === undefined) throw new Error(`no call ${String(index)}`);
    await act(async () => {
      act_(call);
      await Promise.resolve();
      await Promise.resolve();
    });
  }
  const FAILED = 'Could not read the recorded text. Try again.';

  it('shows the whole text as text', async () => {
    click(buttonNamed(mounted.host, 'a'));
    const el = openDialog();
    const titleId = el.getAttribute('aria-labelledby') ?? '';
    expect(document.getElementById(titleId)?.textContent).toBe('Recorded text');
    expect(el.textContent).toContain('Loading');
    expect(calls.map((c) => c.id)).toEqual(['row-a']);

    const text = `<b>${'y'.repeat(20_000)}</b>`;
    await settle(0, (c) => {
      c.resolve({ text, absence: null });
    });
    expect(openDialog().querySelector('pre')?.textContent).toBe(text);
    expect(openDialog().textContent).not.toContain('Loading');
  });

  it.each([
    [
      'null',
      (c: Call) => {
        c.resolve(null);
      },
    ],
    [
      'a rejection',
      (c: Call) => {
        c.reject(new Error('down'));
      },
    ],
    [
      'no text and no reason',
      (c: Call) => {
        c.resolve({ text: null, absence: null });
      },
    ],
  ])('says so when the answer is %s, and reads again on Retry', async (_, answer) => {
    click(buttonNamed(mounted.host, 'a'));
    await settle(0, answer);
    expect(openDialog().textContent).toContain(FAILED);

    click(buttonNamed(openDialog(), 'Retry'));
    expect(openDialog().textContent).not.toContain(FAILED);
    await settle(1, (c) => {
      c.resolve({ text: 'second try', absence: null });
    });
    expect(calls.map((c) => [c.id, c.textIndex])).toEqual([
      ['row-a', 1],
      ['row-a', 1],
    ]);
    expect(openDialog().querySelector('pre')?.textContent).toBe('second try');
  });

  it('treats a read that throws at once as a failure', () => {
    readWhole.mockImplementationOnce(() => {
      throw new Error('down');
    });
    click(buttonNamed(mounted.host, 'a'));
    expect(openDialog().textContent).toContain(FAILED);
  });

  it.each([
    ['expired', 'Body expired'],
    ['not_held', 'Text is not kept here'],
    ['not_recorded', 'No text was recorded'],
  ] as const)('shows the absence %s', async (absence, words) => {
    click(buttonNamed(mounted.host, 'a'));
    await settle(0, (c) => {
      c.resolve({ text: null, absence });
    });
    expect(openDialog().textContent).toContain(words);
    expect(openDialog().querySelector('pre')).toBeNull();
  });

  it('ignores a late answer for a part that is no longer the one open', async () => {
    click(buttonNamed(mounted.host, 'a'));
    click(buttonNamed(openDialog(), 'Close'));
    expect(dialog()).toBeNull();
    click(buttonNamed(mounted.host, 'b'));

    await settle(0, (c) => {
      c.resolve({ text: 'text of a', absence: null });
    });
    expect(openDialog().textContent).not.toContain('text of a');
    await settle(1, (c) => {
      c.resolve({ text: 'text of b', absence: null });
    });
    expect(openDialog().querySelector('pre')?.textContent).toBe('text of b');
  });

  it('ignores a late failure for a part that is no longer the one open', async () => {
    click(buttonNamed(mounted.host, 'a'));
    click(buttonNamed(openDialog(), 'Close'));
    click(buttonNamed(mounted.host, 'b'));
    await settle(0, (c) => {
      c.reject(new Error('late'));
    });
    expect(openDialog().textContent).not.toContain(FAILED);
  });

  it('does not reopen on an answer that arrives after it was closed', async () => {
    click(buttonNamed(mounted.host, 'a'));
    click(buttonNamed(openDialog(), 'Close'));
    await settle(0, (c) => {
      c.resolve({ text: 'late', absence: null });
    });
    expect(dialog()).toBeNull();
  });

  it('leaves an answer that arrives after unmount unread', async () => {
    click(buttonNamed(mounted.host, 'a'));
    unmountMountedRoot(mounted);
    unmounted = true;
    let read = false;
    await settle(0, (c) => {
      c.resolve({
        get text() {
          read = true;
          return 'late';
        },
        absence: null,
      });
    });
    expect(read).toBe(false);
  });

  it('returns focus to the control that was clicked, after a retry too', async () => {
    const opener = buttonNamed(mounted.host, 'a');
    act(() => {
      opener.click();
    });
    await settle(0, (c) => {
      c.resolve(null);
    });
    click(buttonNamed(openDialog(), 'Retry'));
    await settle(1, (c) => {
      c.resolve({ text: 'all', absence: null });
    });
    expect(openDialog().contains(document.activeElement)).toBe(true);
    click(buttonNamed(openDialog(), 'Close'));
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(document.activeElement).toBe(opener);
  });

  it('labels every button', () => {
    click(buttonNamed(mounted.host, 'a'));
    for (const b of buttons(openDialog())) expect(b.textContent).not.toBe('');
    expect(hasButton(openDialog(), 'Close')).toBe(true);
  });
});
