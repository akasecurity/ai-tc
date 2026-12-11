// @vitest-environment jsdom
//
// The Cowork import card's wiring: an action's error is shown until the state
// the server renders next changes, so a refused disable is not explained twice.
import { COWORK_JOB_LEFT_NOTE } from '@akasecurity/dashboard-ui';
import type { CoworkImportToggle } from '@akasecurity/schema';
import { act, createElement } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const setCoworkImport =
  vi.fn<(input: { value: string }) => Promise<{ ok: boolean; error?: string }>>();
vi.mock('../../app/(app)/settings/actions', () => ({
  setCoworkImport: (input: { value: string }) => setCoworkImport(input),
}));

const { CoworkImportPanel } = await import('../../app/(app)/settings/CoworkImportPanel.tsx');

const ON: CoworkImportToggle = { value: 'on', applies: true, installed: true, lastRun: null };
const OFF_LEFT: CoworkImportToggle = { ...ON, value: 'off' };
const REFUSED = 'The background job could not be removed.';

let container: HTMLDivElement;
let root: ReturnType<typeof createRoot>;

function renderPanel(state: CoworkImportToggle): void {
  act(() => {
    root.render(
      createElement(CoworkImportPanel, { state, renderedAt: Date.now(), locale: 'en-US' }),
    );
  });
}

beforeEach(() => {
  setCoworkImport.mockReset();
  container = document.createElement('div');
  document.body.append(container);
  root = createRoot(container);
  renderPanel(ON);
});

afterEach(() => {
  act(() => {
    root.unmount();
  });
  container.remove();
});

async function toggle(): Promise<void> {
  const button = container.querySelector<HTMLButtonElement>('[role="switch"]');
  if (button === null) throw new Error('no switch');
  await act(async () => {
    button.click();
    await Promise.resolve();
  });
}

function alertText(): string | null {
  return container.querySelector('[role="alert"]')?.textContent ?? null;
}

describe('CoworkImportPanel', () => {
  it('shows the error a refused change returns while the state is unchanged', async () => {
    setCoworkImport.mockResolvedValue({ ok: false, error: REFUSED });
    await toggle();
    expect(setCoworkImport).toHaveBeenCalledWith({ value: 'off' });
    expect(alertText()).toBe(REFUSED);
    renderPanel({ ...ON });
    expect(alertText()).toBe(REFUSED);
  });

  it('clears the error once the server renders a new state, leaving one note for the job', async () => {
    setCoworkImport.mockResolvedValue({ ok: false, error: REFUSED });
    await toggle();
    expect(alertText()).toBe(REFUSED);
    renderPanel(OFF_LEFT);
    expect(alertText()).toBeNull();
    expect(container.textContent).toContain(COWORK_JOB_LEFT_NOTE);
  });
});
