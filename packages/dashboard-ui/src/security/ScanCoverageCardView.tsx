import type { ScanCoverageProvider } from '@akasecurity/schema';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardHeading,
  CardIcon,
  CardTitle,
  cn,
  Meter,
  Skeleton,
} from '@akasecurity/ui-kit';

import { COLORS } from '../lib/colors.ts';
import { ShieldCheckIcon } from '../shared/icons.tsx';
import { Lettermark, type ProviderMeta, PROVIDERS } from '../shared/Provider.tsx';
import { WidgetError } from './widget-shared.tsx';

/** Coverage below this percentage is shown in the high-severity color. */
const COVERAGE_WARN_THRESHOLD = 60;

/** One row of a section: its own mark and label beside a coverage number. */
export interface ScanCoverageRow extends ProviderMeta {
  id: string;
  coverage: number;
  supported: boolean;
}

export interface ScanCoverageSection {
  title: string;
  rows: readonly ScanCoverageRow[];
}

export interface ScanCoverageView {
  providers: ScanCoverageProvider[];
  /** Titled groups listed under the providers. */
  sections?: readonly ScanCoverageSection[];
  isLoading: boolean;
  error: string | null;
}

function CoverageRow({ row }: { row: ScanCoverageRow }) {
  const disabled = !row.supported;
  const color =
    row.coverage === 100
      ? COLORS.ok
      : row.coverage >= COVERAGE_WARN_THRESHOLD
        ? COLORS.sevMedium
        : COLORS.sevHigh;
  return (
    <div className={cn('flex items-center gap-2.5', disabled && 'opacity-45')}>
      <span className={cn(disabled && 'grayscale')}>
        <Lettermark short={row.short} color={row.color} />
      </span>
      <span className="w-32 shrink-0 truncate text-ui text-text" title={row.label}>
        {row.label}
        {disabled && <span className="sr-only"> — not yet supported</span>}
      </span>
      {disabled ? (
        // Decorative empty track — coverage is N/A, so no meter semantics.
        <span aria-hidden className="block h-1.5 flex-1 rounded-full bg-surface-3" />
      ) : (
        <Meter
          value={row.coverage}
          max={100}
          color={color}
          height={6}
          aria-label={`${row.label} coverage`}
        />
      )}
      {disabled ? (
        <span className="w-9 shrink-0 text-right text-label font-semibold uppercase tracking-wide text-text-3">
          Soon
        </span>
      ) : (
        <span className="w-9 shrink-0 text-right text-xs font-semibold text-text-2">
          {row.coverage}%
        </span>
      )}
    </div>
  );
}

export function ScanCoverageCardView({
  providers,
  sections = [],
  isLoading,
  error,
}: ScanCoverageView) {
  return (
    <Card className="flex flex-col shadow-sm">
      <CardHeader>
        <CardIcon tone="teal">
          <ShieldCheckIcon aria-hidden focusable={false} className="size-4" />
        </CardIcon>
        <CardHeading>
          <CardTitle>Coverage by provider</CardTitle>
          {/* No range, no past tense, and no "share of". scanCoverage() returns a
              curated per-provider constant — what each host's hook contract EXPOSES
              to AKA, fixed at build time — and echoes the range without reading it.
              Each of those three would claim something the number does not carry: a
              window claims a measurement, a past tense claims scans that ran, and a
              "share of traffic" claims a denominator that does not exist. The value
              is weighted by no call volume and is not computed from a channel
              count either — each is a curated position. */}
          <CardDescription>What each integration exposes to AKA</CardDescription>
        </CardHeading>
      </CardHeader>
      <CardContent aria-busy={isLoading} className="flex flex-col gap-2.5">
        {error ? (
          <WidgetError message={error} />
        ) : isLoading ? (
          [0, 1, 2, 3, 4].map((i) => <Skeleton key={i} className="h-6 w-full" />)
        ) : (
          <>
            {providers.map((p) => (
              <CoverageRow
                key={p.provider}
                row={{ ...PROVIDERS[p.provider], ...p, id: p.provider }}
              />
            ))}
            {sections.map((section) => (
              <section
                key={section.title}
                aria-label={section.title}
                className="flex flex-col gap-2.5 border-t border-border pt-2.5"
              >
                <h3 className="text-label font-semibold text-text-3">{section.title}</h3>
                {section.rows.map((row) => (
                  <CoverageRow key={row.id} row={row} />
                ))}
              </section>
            ))}
          </>
        )}
      </CardContent>
    </Card>
  );
}
