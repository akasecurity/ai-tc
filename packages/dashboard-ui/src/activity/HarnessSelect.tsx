'use client';
// Multi-select harness filter. Empty selection == "All harnesses"; selecting every
// harness collapses back to All. Built on the ui-kit DropdownMenu (Radix) — the
// checkbox items keep the menu open on toggle via preventDefault.
import type { Harness } from '@akasecurity/schema';
import {
  Badge,
  cn,
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@akasecurity/ui-kit';

import { ChevronDownIcon, TerminalIcon } from '../shared/icons.tsx';
import { PROVIDERS } from '../shared/Provider.tsx';
import { HARNESS_IDS } from './meta.ts';

export function HarnessSelect({
  value,
  onChange,
  options,
  compact = false,
}: {
  value: Harness[];
  onChange: (next: Harness[]) => void;
  /** Harnesses to offer — defaults to the full enum. Callers pass the harnesses
   * that actually have data so the menu isn't padded with unused ones. Rendered
   * in the canonical HARNESS_IDS order regardless of the passed order. */
  options?: Harness[];
  /** Fits a narrow trigger: one line, with "All harnesses" shown as "All". */
  compact?: boolean;
}) {
  // Offer the present harnesses, but ALWAYS keep an already-selected one visible
  // even if it dropped out of the current range's facets — otherwise narrowing
  // the range after selecting a harness would leave no checkbox to uncheck it
  // (only "All harnesses" could clear it).
  const available = options
    ? HARNESS_IDS.filter((id) => options.includes(id) || value.includes(id))
    : HARNESS_IDS;
  const all = value.length === 0;
  const first = value[0];
  const label = all
    ? 'All harnesses'
    : value.length === 1 && first
      ? PROVIDERS[first].label
      : `${String(value.length)} harnesses`;

  function toggle(id: Harness) {
    const next = value.includes(id) ? value.filter((x) => x !== id) : [...value, id];
    // Selecting every AVAILABLE harness reads the same as "All".
    onChange(next.length === available.length ? [] : next);
  }

  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        className={cn(
          'group flex h-8.5 w-full items-center gap-2 rounded-lg border bg-surface-2 px-2.5 text-sm focus:outline-hidden focus-visible:ring-2 focus-visible:ring-primary/40',
          all ? 'border-border-field' : 'border-primary',
        )}
      >
        {!compact && (
          <TerminalIcon
            aria-hidden
            focusable={false}
            className={cn('size-3.5 shrink-0', all ? 'text-text-3' : 'text-primary')}
          />
        )}
        {compact ? (
          <span className="min-w-0 flex-1 truncate text-left font-medium text-text">
            {all ? (
              <>
                All<span className="sr-only"> harnesses</span>
              </>
            ) : (
              label
            )}
          </span>
        ) : (
          <span className="flex-1 text-left font-medium text-text">{label}</span>
        )}
        {!all && !compact && (
          <Badge variant="primary" className="px-1.5 py-0 text-label bg-surface-2">
            {value.length}
          </Badge>
        )}
        <ChevronDownIcon
          aria-hidden
          focusable={false}
          className="size-3.5 shrink-0 text-text-3 transition-transform group-data-[state=open]:rotate-180"
        />
      </DropdownMenuTrigger>
      <DropdownMenuContent
        align="start"
        className={cn('w-(--radix-dropdown-menu-trigger-width)', compact && 'min-w-48')}
      >
        <DropdownMenuCheckboxItem
          checked={all}
          onCheckedChange={() => {
            onChange([]);
          }}
          onSelect={(e) => {
            e.preventDefault();
          }}
        >
          All harnesses
        </DropdownMenuCheckboxItem>
        <DropdownMenuSeparator />
        {available.map((id) => (
          <DropdownMenuCheckboxItem
            key={id}
            checked={value.includes(id)}
            onCheckedChange={() => {
              toggle(id);
            }}
            onSelect={(e) => {
              e.preventDefault();
            }}
          >
            <span className="flex items-center gap-2">
              <span
                className="size-2 shrink-0 rounded-xs"
                style={{ background: PROVIDERS[id].color }}
              />
              {PROVIDERS[id].label}
            </span>
          </DropdownMenuCheckboxItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
