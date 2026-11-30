// @vitest-environment jsdom
//
// The exceptions route's bulk-approve wiring, driven through real clicks: the
// selection held by the client, the batch Server Action it calls, and what the
// dialog keeps after a partial or whole refusal.
import type { BlockedDetectionDescriptor } from '@akasecurity/schema';
import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { BatchApproveResult } from '../../app/(app)/exceptions/actions.ts';

vi.mock('next/navigation', () => ({
  usePathname: () => '/exceptions',
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
}));

const approveBlockedBatch = vi.fn<(input: unknown) => Promise<BatchApproveResult>>();
vi.mock('../../app/(app)/exceptions/actions', () => ({
  approveBlocked: vi.fn(),
  approveBlockedBatch: (input: unknown) => approveBlockedBatch(input),
  rotateKey: vi.fn(),
}));

const { ExceptionsClient } = await import('../../app/(app)/exceptions/ExceptionsClient.tsx');
const { NavigationTransitionProvider } =
  await import('../../app/components/NavigationTransition.tsx');

const KEY_VERSION = 2;
const RENDERED_AT = Date.parse('2026-08-01T00:30:00.000Z');

function blockedRow(reference: string, maskedValue: string): BlockedDetectionDescriptor {
  return {
    reference,
    ruleId: 'secrets/aws-access-key',
    category: 'secret',
    keyVersion: KEY_VERSION,
    maskedValue,
    sessionId: null,
    repo: 'acme/api',
    blockedAt: '2026-08-01T00:00:00.000Z',
  };
}

const BLOCKED = [blockedRow('blk-a', 'A****1'), blockedRow('blk-b', 'A****2')];

let host: HTMLDivElement;
let root: Root;

beforeEach(() => {
  (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  approveBlockedBatch.mockReset();
  host = document.createElement('div');
  document.body.append(host);
  root = createRoot(host);
  act(() => {
    root.render(
      createElement(
        NavigationTransitionProvider,
        null,
        createElement(ExceptionsClient, {
          items: [],
          blocked: BLOCKED,
          includeTerminal: false,
          blockedWindow: '30m' as const,
          keyState: { status: 'present', version: KEY_VERSION },
          activePermanent: [],
          approvableBlocked: BLOCKED.length,
          vaultFingerprints: { stale: 0, total: 0 },
          renderedAt: RENDERED_AT,
        }),
      ),
    );
  });
});

afterEach(() => {
  act(() => {
    root.unmount();
  });
  host.remove();
});

function click(el: Element | null | undefined): void {
  expect(el, 'element to click was not found').toBeTruthy();
  act(() => {
    (el as HTMLElement).click();
  });
}

function button(text: RegExp): HTMLButtonElement | undefined {
  return [...document.querySelectorAll<HTMLButtonElement>('button')].find((b) =>
    text.test(b.textContent.trim()),
  );
}

const valueDescriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');

function type(input: HTMLInputElement | null, value: string): void {
  if (input === null) throw new Error('input to type into was not found');
  // eslint-disable-next-line @typescript-eslint/unbound-method
  const setter = valueDescriptor?.set;
  if (setter === undefined) throw new Error('HTMLInputElement has no value setter');
  act(() => {
    Reflect.apply(setter, input, [value]);
    input.dispatchEvent(new Event('input', { bubbles: true }));
  });
}

async function settle(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

const dialogTitle = () => document.querySelector('[role="dialog"] h2')?.textContent ?? null;

function selectBothAndOpen(): void {
  click(document.querySelector('input[aria-label="Select blk-a"]'));
  click(document.querySelector('input[aria-label="Select blk-b"]'));
  click(button(/^Approve selected \(2\)$/));
  click(button(/^1 hour$/));
  type(
    document.querySelector<HTMLInputElement>('input[placeholder="Why this value may pass"]'),
    'fixture keys',
  );
}

describe('bulk approve on the exceptions route', () => {
  it('sends every selected reference with the shared terms, then closes and clears the selection', async () => {
    approveBlockedBatch.mockResolvedValue({
      ok: true,
      granted: ['blk-a', 'blk-b'],
      failures: [],
    });
    selectBothAndOpen();
    expect(dialogTitle()).toBe('Approve 2 blocked detections');

    click(button(/^Grant 2 exceptions$/));
    await settle();

    expect(approveBlockedBatch).toHaveBeenCalledWith({
      references: ['blk-a', 'blk-b'],
      scope: '1h',
      reason: 'fixture keys',
    });
    expect(dialogTitle()).toBeNull();
    expect(button(/^Approve selected/)?.disabled).toBe(true);
  });

  it('keeps only the refused rows in the dialog after a partial grant, each with its reason', async () => {
    approveBlockedBatch.mockResolvedValue({
      ok: false,
      granted: ['blk-a'],
      failures: [
        { reference: 'blk-b', error: 'An active exception for this value already exists.' },
      ],
    });
    selectBothAndOpen();
    click(button(/^Grant 2 exceptions$/));
    await settle();

    expect(dialogTitle()).toBe('Approve 1 blocked detection');
    const list = document.querySelector('[aria-label="Selected detections"]');
    expect(list?.textContent).not.toContain('blk-a');
    expect(list?.textContent).toContain('already exists');
    expect(document.body.textContent).toContain('Granted 1; the rows below were not granted.');
    expect(button(/^Approve selected/)?.textContent).toBe('Approve selected (1)');
  });

  it('says so when no row could be granted', async () => {
    approveBlockedBatch.mockResolvedValue({
      ok: false,
      granted: [],
      failures: [
        { reference: 'blk-a', error: 'expired' },
        { reference: 'blk-b', error: 'expired' },
      ],
    });
    selectBothAndOpen();
    click(button(/^Grant 2 exceptions$/));
    await settle();

    expect(dialogTitle()).toBe('Approve 2 blocked detections');
    expect(document.body.textContent).toContain(
      'None of the selected detections could be granted.',
    );
  });

  it('shows a refusal of the whole request as it came back', async () => {
    approveBlockedBatch.mockResolvedValue({
      ok: false,
      error: 'Could not read the local store (~/.aka/data/aka.db).',
      granted: [],
      failures: [],
    });
    selectBothAndOpen();
    click(button(/^Grant 2 exceptions$/));
    await settle();

    expect(document.body.textContent).toContain('Could not read the local store');
  });

  it('clears the refusal when the dialog is cancelled and reopened', async () => {
    approveBlockedBatch.mockResolvedValue({
      ok: false,
      error: 'Could not read the local store (~/.aka/data/aka.db).',
      granted: [],
      failures: [],
    });
    selectBothAndOpen();
    click(button(/^Grant 2 exceptions$/));
    await settle();

    click(button(/^Cancel$/));
    expect(dialogTitle()).toBeNull();

    click(button(/^Approve selected \(2\)$/));
    expect(document.body.textContent).not.toContain('Could not read the local store');
  });
});
