// @vitest-environment jsdom
import type { ActionTaken, TranscriptFinding } from '@akasecurity/schema';
import { TONE_PARTS } from '@akasecurity/ui-kit';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { AkaNote, AkaNotes } from '../../../src/activity/transcript/AkaNote.tsx';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
} from '../../helpers/react-root.ts';
import { buttonNamed, buttons, finding } from './fixtures.ts';

let mounted: MountedRoot;

beforeEach(() => {
  mounted = mountRoot();
});

afterEach(() => {
  unmountMountedRoot(mounted);
});

function many(count: number): TranscriptFinding[] {
  return Array.from({ length: count }, (_, i) =>
    finding({ findingId: `f${String(i)}`, name: `Rule ${String(i)}` }),
  );
}

describe('AkaNote', () => {
  it.each([
    ['block', 'Blocked', 'critical'],
    ['redact', 'Masked', 'medium'],
    ['warn', 'Warned', 'high'],
    ['log', 'Logged', 'primary'],
    ['allow', 'Allowed', 'neutral'],
  ] as const)('says what %s did in words, in its own tone', (action, label, tone) => {
    renderRoot(mounted.root, <AkaNote finding={finding({ action })} href={null} />);

    expect(mounted.host.textContent).toBe(`${label}Email address · medium`);
    expect(mounted.host.querySelector('svg')?.getAttribute('aria-hidden')).toBe('true');
    const chip = mounted.host.querySelector('[data-slot="aka-note-label"]');
    expect(chip?.classList.contains(TONE_PARTS[tone].fill)).toBe(true);
    expect(chip?.classList.contains(TONE_PARTS[tone].text)).toBe(true);
  });

  it('links to the finding only when it is given an address', () => {
    renderRoot(mounted.root, <AkaNote finding={finding()} href="/findings?id=finding-1" />);
    const link = mounted.host.querySelector('a');
    expect(link?.textContent).toBe('Open finding');
    expect(link?.getAttribute('href')).toBe('/findings?id=finding-1');

    renderRoot(mounted.root, <AkaNote finding={finding()} href={null} />);
    expect(mounted.host.querySelector('a')).toBeNull();
  });

  it('shows an action it does not know by its own name', () => {
    const action = 'quarantine' as ActionTaken;
    renderRoot(mounted.root, <AkaNote finding={finding({ action })} href={null} />);
    expect(mounted.host.textContent).toContain('quarantine');
  });
});

describe('AkaNotes', () => {
  function notes(props: Partial<Parameters<typeof AkaNotes>[0]> = {}): void {
    renderRoot(
      mounted.root,
      <AkaNotes findings={[]} exceptionApplied={false} locale="en-US" {...props} />,
    );
  }
  const items = () => [...mounted.host.querySelectorAll('li')].map((li) => li.textContent);

  it('draws nothing for a step with no finding and no exception', () => {
    notes();
    expect(mounted.host.innerHTML).toBe('');
  });

  it('shows three notes with no button', () => {
    notes({ findings: many(3) });
    expect(items()).toHaveLength(3);
    expect(buttons(mounted.host)).toEqual([]);
  });

  it('holds the rest back behind a button that expands', () => {
    notes({ findings: many(5) });
    expect(items()).toHaveLength(3);

    const more = buttonNamed(mounted.host, '+2 more');
    expect(more.getAttribute('aria-expanded')).toBe('false');
    act(() => {
      more.click();
    });
    expect(items()).toHaveLength(5);
    expect(more.getAttribute('aria-expanded')).toBe('true');
  });

  it('counts the rest in the reader’s locale', () => {
    notes({ findings: many(1237), locale: 'de-DE' });
    buttonNamed(mounted.host, '+1.234 more');
  });

  it('puts the strongest action first, then severity, then recorded order', () => {
    const rows = [
      ['a', 'allow', 'critical'],
      ['b', 'log', 'low'],
      ['c', 'quarantine', 'critical'],
      ['d', 'warn', 'low'],
      ['e', 'warn', 'critical'],
      ['f', 'redact', 'medium'],
      ['g', 'redact', 'medium'],
      ['h', 'block', 'low'],
      ['i', 'warn', 'high'],
    ] as const;
    notes({
      exceptionApplied: true,
      findings: rows.map(([name, action, severity]) =>
        finding({ findingId: name, name, action: action as ActionTaken, severity }),
      ),
    });
    const names = () => items().map((t) => /(?:ed|quarantine)(\w) ·/.exec(t)?.[1] ?? t);
    expect(names()).toEqual(['h', 'f', 'g']);
    act(() => {
      buttonNamed(mounted.host, '+7 more').click();
    });
    expect(names()).toEqual([
      ...['h', 'f', 'g', 'e', 'i', 'd', 'b', 'a', 'c'],
      'An exception applied to this step.',
    ]);
  });

  it('says an exception applied without naming a finding', () => {
    notes({ exceptionApplied: true });
    expect(items()).toEqual(['An exception applied to this step.']);
  });

  it('counts the exception as one of the notes', () => {
    notes({ findings: many(3), exceptionApplied: true });
    expect(items()).not.toContain('An exception applied to this step.');
    act(() => {
      buttonNamed(mounted.host, '+1 more').click();
    });
    expect(items()).toContain('An exception applied to this step.');
  });

  it('asks the host where each finding is and draws no link where it has no answer', () => {
    const asked: unknown[] = [];
    notes({
      findings: many(2),
      linkHref: (link, id) => {
        asked.push([link, id]);
        return id === 'f1' ? '/f/f1' : null;
      },
    });
    expect(asked).toEqual([
      ['detections', 'f0'],
      ['detections', 'f1'],
    ]);
    expect([...mounted.host.querySelectorAll('a')].map((a) => a.getAttribute('href'))).toEqual([
      '/f/f1',
    ]);
  });
});
