// @vitest-environment jsdom
import { act, useEffect } from 'react';
import { hydrateRoot, type Root } from 'react-dom/client';
import { renderToString } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type * as ViewModeModule from '../../src/activity/view-mode.ts';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
  unmountRoot,
} from '../helpers/react-root.ts';

const KEY = 'aka-activity-view';

let mounted: MountedRoot;
let store: Map<string, string>;
let blocked: { read: boolean; write: boolean };
let mode: typeof ViewModeModule;
let reads: number;
let chooseMode: (mode: ViewModeModule.ActivityViewMode) => void;

beforeEach(async () => {
  mounted = mountRoot();
  store = new Map();
  reads = 0;
  blocked = { read: false, write: false };
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => {
      reads += 1;
      if (blocked.read) throw new Error('blocked');
      return store.get(key) ?? null;
    },
    setItem: (key: string, value: string) => {
      if (blocked.write) throw new Error('blocked');
      store.set(key, value);
    },
  });
  vi.resetModules();
  mode = await import('../../src/activity/view-mode.ts');
});

afterEach(() => {
  unmountMountedRoot(mounted);
  vi.unstubAllGlobals();
});

function Probe({ name }: { name: string }) {
  const [value, choose] = mode.useActivityViewMode();
  useEffect(() => {
    chooseMode = choose;
  }, [choose]);
  return (
    <button
      type="button"
      data-name={name}
      onClick={() => {
        choose('raw');
      }}
    >
      {value}
    </button>
  );
}

const probe = (name = 'one') =>
  mounted.host.querySelector<HTMLButtonElement>(`[data-name="${name}"]`);

function choose(name = 'one'): void {
  act(() => {
    probe(name)?.click();
  });
}

function elsewhere(key: string | null): void {
  act(() => {
    window.dispatchEvent(new StorageEvent('storage', { key }));
  });
}

describe('useActivityViewMode', () => {
  it.each([
    [null, 'transcript'],
    ['transcript', 'transcript'],
    ['audit', 'audit'],
    ['raw', 'raw'],
    ['', 'transcript'],
    ['timeline', 'transcript'],
    ['toString', 'transcript'],
  ])('reads a stored %j as %s', (stored, expected) => {
    if (stored !== null) store.set(KEY, stored);
    renderRoot(mounted.root, <Probe name="one" />);
    expect(probe()?.textContent).toBe(expected);
  });

  it('stores a choice', () => {
    renderRoot(mounted.root, <Probe name="one" />);
    choose();
    expect(probe()?.textContent).toBe('raw');
    expect(store.get(KEY)).toBe('raw');
  });

  it('opens on the transcript when storage throws, and the switch still works', () => {
    blocked = { read: true, write: true };
    renderRoot(mounted.root, <Probe name="one" />);
    expect(probe()?.textContent).toBe('transcript');
    choose();
    expect(probe()?.textContent).toBe('raw');
  });

  it('keeps a choice that could not be stored over an older stored one', () => {
    store.set(KEY, 'audit');
    blocked.write = true;
    renderRoot(mounted.root, <Probe name="one" />);
    choose();
    expect(probe()?.textContent).toBe('raw');

    store.set(KEY, 'transcript');
    elsewhere(KEY);
    expect(probe()?.textContent).toBe('transcript');
  });

  it('reads storage again once a choice is stored after a failed one', () => {
    blocked.write = true;
    renderRoot(mounted.root, <Probe name="one" />);
    choose();
    blocked.write = false;
    choose();
    store.set(KEY, 'audit');
    renderRoot(mounted.root, <Probe name="one" key="again" />);
    expect(probe()?.textContent).toBe('audit');
  });

  it('shares a choice between two mounted views', () => {
    renderRoot(
      mounted.root,
      <>
        <Probe name="one" />
        <Probe name="two" />
      </>,
    );
    choose('two');
    expect(probe('one')?.textContent).toBe('raw');
    expect(probe('two')?.textContent).toBe('raw');
  });

  it('follows a choice made in another tab, and no other key', () => {
    renderRoot(mounted.root, <Probe name="one" />);
    store.set(KEY, 'audit');
    elsewhere('some-other-key');
    expect(probe()?.textContent).toBe('transcript');
    elsewhere(KEY);
    expect(probe()?.textContent).toBe('audit');
    store.clear();
    elsewhere(null);
    expect(probe()?.textContent).toBe('transcript');
  });

  it('lets no later change reach a view that has gone away', () => {
    renderRoot(mounted.root, <Probe name="one" />);
    const gone = chooseMode;
    renderRoot(mounted.root, <p />);
    reads = 0;
    elsewhere(KEY);
    act(() => {
      gone('audit');
    });
    expect(store.get(KEY)).toBe('audit');
    expect(reads).toBe(0);
  });

  it('opens on the transcript where there is no storage at all', () => {
    vi.stubGlobal('localStorage', undefined);
    renderRoot(mounted.root, <Probe name="one" />);
    expect(probe()?.textContent).toBe('transcript');
    choose();
    expect(probe()?.textContent).toBe('raw');
  });

  it('renders the transcript on the server and hydrates two views to the stored choice', () => {
    store.set(KEY, 'audit');
    const two = (
      <>
        <Probe name="pane" />
        <Probe name="inspector" />
      </>
    );
    const host = document.createElement('div');
    host.innerHTML = renderToString(two);
    const shown = () => [...host.querySelectorAll('button')].map((b) => b.textContent);
    expect(shown()).toEqual(['transcript', 'transcript']);

    document.body.append(host);
    const onRecoverableError = vi.fn();
    let root: Root | undefined;
    act(() => {
      root = hydrateRoot(host, two, { onRecoverableError });
    });
    expect(onRecoverableError).not.toHaveBeenCalled();
    expect(shown()).toEqual(['audit', 'audit']);
    act(() => {
      host.querySelector('button')?.click();
    });
    expect(shown()).toEqual(['raw', 'raw']);
    if (root) unmountRoot(root);
    host.remove();
  });
});

describe('the remembered toggles', () => {
  function Flags() {
    const [details, setDetails] = mode.useActivityDetailsOpen();
    const [inPane, setInPane] = mode.useActivitySummaryOpen(false);
    const [inInspector, setInInspector] = mode.useActivitySummaryOpen(true);
    const flags: [string, boolean, (open: boolean) => void][] = [
      ['details', details, setDetails],
      ['pane', inPane, setInPane],
      ['inspector', inInspector, setInInspector],
    ];
    return flags.map(([name, open, set]) => (
      <button
        key={name}
        type="button"
        data-name={name}
        onClick={() => {
          set(!open);
        }}
      >
        {String(open)}
      </button>
    ));
  }
  const shown = () => ['details', 'pane', 'inspector'].map((name) => probe(name)?.textContent);

  it('closes the details and the pane’s summary, and opens the inspector’s, by default', () => {
    renderRoot(mounted.root, <Flags />);
    expect(shown()).toEqual(['false', 'false', 'true']);
  });

  it('reads and stores each under its own key', () => {
    store.set('aka-activity-details', 'shown');
    store.set('aka-activity-summary-inspector', 'hidden');
    renderRoot(mounted.root, <Flags />);
    expect(shown()).toEqual(['true', 'false', 'false']);
    choose('pane');
    expect(shown()).toEqual(['true', 'true', 'false']);
    expect(store.get('aka-activity-summary-pane')).toBe('shown');
    expect(store.get('aka-activity-summary-inspector')).toBe('hidden');
    choose('details');
    expect(store.get('aka-activity-details')).toBe('hidden');
  });

  it.each(['', 'true', 'open', 'toString'])('reads a stored %j as the default', (stored) => {
    for (const key of ['details', 'summary-pane', 'summary-inspector']) {
      store.set(`aka-activity-${key}`, stored);
    }
    renderRoot(mounted.root, <Flags />);
    expect(shown()).toEqual(['false', 'false', 'true']);
  });

  it('keeps a choice that could not be stored for the life of the page', () => {
    blocked.write = true;
    renderRoot(mounted.root, <Flags />);
    choose('inspector');
    expect(shown()).toEqual(['false', 'false', 'false']);
    expect(store.size).toBe(0);
  });

  it('follows a change made in another tab', () => {
    renderRoot(mounted.root, <Flags />);
    store.set('aka-activity-details', 'shown');
    elsewhere('aka-activity-view');
    expect(shown()).toEqual(['false', 'false', 'true']);
    elsewhere('aka-activity-details');
    expect(shown()).toEqual(['true', 'false', 'true']);
  });
});
