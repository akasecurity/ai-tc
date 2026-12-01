// @vitest-environment jsdom
import { act } from 'react';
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

beforeEach(async () => {
  mounted = mountRoot();
  store = new Map();
  blocked = { read: false, write: false };
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => {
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

  it('stops listening when its view goes away', () => {
    const remove = vi.spyOn(window, 'removeEventListener');
    renderRoot(mounted.root, <Probe name="one" />);
    renderRoot(mounted.root, <p />);
    expect(remove.mock.calls.filter(([type]) => type === 'storage')).toHaveLength(1);
    remove.mockRestore();
  });

  it('renders the transcript on the server and hydrates to the stored choice', () => {
    store.set(KEY, 'audit');
    const html = renderToString(<Probe name="server" />);
    expect(html).toContain('transcript');

    const host = document.createElement('div');
    host.innerHTML = html;
    document.body.append(host);
    const onRecoverableError = vi.fn();
    let root: Root | undefined;
    act(() => {
      root = hydrateRoot(host, <Probe name="server" />, { onRecoverableError });
    });
    expect(onRecoverableError).not.toHaveBeenCalled();
    expect(host.textContent).toBe('audit');
    if (root) unmountRoot(root);
    host.remove();
  });
});
