// @vitest-environment jsdom
//
// Multi-select on the blocked ledger and the bulk grant dialog, driven through
// real clicks and typing.
import type { BlockedDetectionDescriptor } from '@akasecurity/schema';
import { KEYWORD_GRANT_NOTE } from '@akasecurity/schema';
import { act, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { BlockedLedgerView } from '../../src/exceptions/BlockedLedgerView.tsx';
import {
  BulkApproveExceptionsDialog,
  type BulkApproveFailure,
  type BulkApproveSubmission,
} from '../../src/exceptions/BulkApproveExceptionsDialog.tsx';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
} from '../helpers/react-root.ts';

const RENDERED_AT = Date.parse('2026-08-01T00:30:00.000Z');

const row = (
  reference: string,
  maskedValue: string,
  keyVersion = 1,
): BlockedDetectionDescriptor => ({
  reference,
  ruleId: 'secrets/aws-access-key',
  category: 'secret',
  keyVersion,
  maskedValue,
  sessionId: null,
  repo: 'acme/api',
  blockedAt: '2026-08-01T00:00:00.000Z',
});

const ROW_A = row('blk-a', 'A****1');
const ROW_B = row('blk-b', 'A****2');
const ROWS = [ROW_A, ROW_B, row('blk-stale', 'A****3', 0)];
const STALE_REASON = 'Recorded under an older key.';

let mounted: MountedRoot;

beforeEach(() => {
  mounted = mountRoot();
});

afterEach(() => {
  unmountMountedRoot(mounted);
});

function click(el: Element | null | undefined): void {
  expect(el, 'element to click was not found').toBeTruthy();
  act(() => {
    (el as HTMLElement).click();
  });
}

const valueDescriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');

function type(input: HTMLInputElement | null | undefined, value: string): void {
  if (!input) throw new Error('input to type into was not found');
  // eslint-disable-next-line @typescript-eslint/unbound-method
  const setter = valueDescriptor?.set;
  if (setter === undefined) throw new Error('HTMLInputElement has no value setter');
  act(() => {
    Reflect.apply(setter, input, [value]);
    input.dispatchEvent(new Event('input', { bubbles: true }));
  });
}

function button(text: RegExp): HTMLButtonElement | undefined {
  return [...document.querySelectorAll<HTMLButtonElement>('button')].find((b) =>
    text.test(b.textContent.trim()),
  );
}

function checkbox(label: string): HTMLInputElement | null {
  return document.querySelector<HTMLInputElement>(`input[type="checkbox"][aria-label="${label}"]`);
}

describe('selecting rows on the blocked ledger', () => {
  let approvedSelected: number;
  let lastSelection: string[];

  function Harness({ items }: { items: BlockedDetectionDescriptor[] }) {
    const [selected, setSelected] = useState<ReadonlySet<string>>(() => new Set());
    lastSelection = [...selected];
    return (
      <BlockedLedgerView
        items={items}
        onApprove={() => undefined}
        blockedWindow="30m"
        onBlockedWindowChange={() => undefined}
        blockReason={(r) => (r.keyVersion === 0 ? STALE_REASON : null)}
        renderedAt={RENDERED_AT}
        selection={{
          selected,
          onChange: setSelected,
          onApproveSelected: () => {
            approvedSelected += 1;
          },
        }}
      />
    );
  }

  beforeEach(() => {
    approvedSelected = 0;
    lastSelection = [];
  });

  it('renders no checkboxes when the host does not ask for selection', () => {
    renderRoot(
      mounted.root,
      <BlockedLedgerView
        items={ROWS}
        onApprove={() => undefined}
        blockedWindow="30m"
        onBlockedWindowChange={() => undefined}
        blockReason={() => null}
        renderedAt={RENDERED_AT}
      />,
    );
    expect(document.querySelectorAll('input[type="checkbox"]')).toHaveLength(0);
    expect(button(/^Approve selected/)).toBeUndefined();
  });

  it('offers a checkbox per row, disabled on a row that cannot be approved', () => {
    renderRoot(mounted.root, <Harness items={ROWS} />);
    expect(checkbox('Select blk-a')?.disabled).toBe(false);
    expect(checkbox('Select blk-b')?.disabled).toBe(false);
    expect(checkbox('Select blk-stale')?.disabled).toBe(true);
    expect(checkbox('Select blk-stale')?.getAttribute('aria-describedby')).toBe(
      'blocked-reason-blk-stale',
    );
  });

  it('keeps Approve selected disabled until a row is picked, then hands off to the host', () => {
    renderRoot(mounted.root, <Harness items={ROWS} />);
    expect(button(/^Approve selected/)?.disabled).toBe(true);

    click(checkbox('Select blk-b'));
    expect(lastSelection).toEqual(['blk-b']);
    expect(button(/^Approve selected/)?.textContent).toBe('Approve selected (1)');

    click(button(/^Approve selected/));
    expect(approvedSelected).toBe(1);
  });

  it('unchecking a row takes it out of the selection', () => {
    renderRoot(mounted.root, <Harness items={ROWS} />);
    click(checkbox('Select blk-a'));
    click(checkbox('Select blk-b'));
    click(checkbox('Select blk-a'));
    expect(lastSelection).toEqual(['blk-b']);
  });

  it('select-all takes every approvable row and never an unapprovable one', () => {
    renderRoot(mounted.root, <Harness items={ROWS} />);
    click(checkbox('Select every approvable detection'));
    expect(new Set(lastSelection)).toEqual(new Set(['blk-a', 'blk-b']));
    expect(checkbox('Select every approvable detection')?.checked).toBe(true);

    click(checkbox('Select every approvable detection'));
    expect(lastSelection).toEqual([]);
  });

  it('marks select-all as partial while only some rows are picked', () => {
    renderRoot(mounted.root, <Harness items={ROWS} />);
    click(checkbox('Select blk-a'));
    const all = checkbox('Select every approvable detection');
    expect(all?.checked).toBe(false);
    expect(all?.indeterminate).toBe(true);
  });

  it('does not count a selected row that has left the list', () => {
    renderRoot(mounted.root, <Harness items={ROWS} />);
    click(checkbox('Select blk-a'));
    click(checkbox('Select blk-b'));
    renderRoot(mounted.root, <Harness items={[ROW_B]} />);
    expect(button(/^Approve selected/)?.textContent).toBe('Approve selected (1)');
  });
});

describe('the bulk grant dialog', () => {
  const entries = [ROW_A, ROW_B];
  let submissions: BulkApproveSubmission[];
  let openChanges: boolean[];

  function render(failures: BulkApproveFailure[] = [], busy = false): void {
    renderRoot(
      mounted.root,
      <BulkApproveExceptionsDialog
        entries={entries}
        open
        onOpenChange={(next) => {
          openChanges.push(next);
        }}
        onSubmit={(s) => {
          submissions.push(s);
        }}
        failures={failures}
        busy={busy}
      />,
    );
  }

  const reasonInput = () =>
    document.querySelector<HTMLInputElement>('input[placeholder="Why this value may pass"]');
  const grantButton = () => button(/^Grant \d+ exceptions?$/);

  beforeEach(() => {
    submissions = [];
    openChanges = [];
  });

  it('lists every selected value and names the count on the grant button', () => {
    render();
    const list = document.querySelector('[aria-label="Selected detections"]');
    expect(list?.textContent).toContain('A****1');
    expect(list?.textContent).toContain('A****2');
    expect(grantButton()?.textContent).toBe('Grant 2 exceptions');
  });

  it('needs a scope and a reason, then submits one set of terms for every row', () => {
    render();
    expect(grantButton()?.disabled).toBe(true);

    click(button(/^1 hour$/));
    expect(grantButton()?.disabled).toBe(true);
    type(reasonInput(), '  fixture keys ');
    expect(grantButton()?.disabled).toBe(false);

    click(grantButton());
    expect(submissions).toEqual([
      { references: ['blk-a', 'blk-b'], scope: '1h', reason: 'fixture keys' },
    ]);
  });

  it('asks for every masked value to be retyped before a permanent grant', () => {
    render();
    click(button(/^Permanent$/));
    type(reasonInput(), 'x');

    const confirmA = document.querySelector<HTMLInputElement>(
      'input[aria-label="Retype A****1 to confirm blk-a"]',
    );
    const confirmB = document.querySelector<HTMLInputElement>(
      'input[aria-label="Retype A****2 to confirm blk-b"]',
    );
    type(confirmA, 'A****1');
    expect(grantButton()?.disabled).toBe(true);
    type(confirmB, 'A****1');
    expect(grantButton()?.disabled).toBe(true);
    type(confirmB, 'A****2');
    expect(grantButton()?.disabled).toBe(false);

    click(grantButton());
    expect(submissions[0]?.confirmations).toEqual({ 'blk-a': 'A****1', 'blk-b': 'A****2' });
  });

  it('shows each refused row with its own reason', () => {
    render([{ reference: 'blk-b', error: 'An active exception for this value already exists.' }]);
    const items = [...document.querySelectorAll('[aria-label="Selected detections"] li')];
    expect(items[0]?.textContent).not.toContain('already exists');
    expect(items[1]?.textContent).toContain('already exists');
  });

  it('cannot be dismissed while a submission is in flight', () => {
    render([], true);
    expect(button(/^Cancel$/)?.disabled).toBe(true);
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(openChanges).toEqual([]);

    render([], false);
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(openChanges).toEqual([false]);
  });

  it('clears what was entered when cancelled', () => {
    render();
    click(button(/^1 hour$/));
    type(reasonInput(), 'half typed');

    click(button(/^Cancel$/));
    expect(openChanges).toEqual([false]);
    expect(reasonInput()?.value).toBe('');
    expect(grantButton()?.disabled).toBe(true);
  });
});

describe('a keyword rule in a bulk grant', () => {
  const notes = () => document.body.textContent.split(KEYWORD_GRANT_NOTE).length - 1;
  const open = (keywordRuleIds: string[]) => {
    renderRoot(
      mounted.root,
      <BulkApproveExceptionsDialog
        entries={[ROW_A, { ...ROW_B, ruleId: 'core-pii/name' }]}
        open
        onOpenChange={() => undefined}
        onSubmit={() => undefined}
        keywordRuleIds={keywordRuleIds}
      />,
    );
  };

  it('says what the grant excepts, on that row only', () => {
    open(['core-pii/name']);
    expect(notes()).toBe(1);
    open([]);
    expect(notes()).toBe(0);
  });
});
