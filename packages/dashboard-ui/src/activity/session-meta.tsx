'use client';
import {
  type ActivitySession,
  HARNESS,
  type Harness,
  type SessionTokenReport,
} from '@akasecurity/schema';
import { Button, cn } from '@akasecurity/ui-kit';
import type { ReactNode } from 'react';

import { formatNumber } from '../lib/numberFormat.ts';
import { MetaItem } from '../shared/DetailFields.tsx';
import {
  ArrowDownIcon,
  ArrowUpIcon,
  ArrowUpRightIcon,
  BoltIcon,
  DownloadIcon,
  ExpandIcon,
  TerminalIcon,
} from '../shared/icons.tsx';
import { WidgetEmpty } from '../shared/widget-state.tsx';
import { MetaChips, ToolChip } from './atoms.tsx';
import { AuditTimelineView, type BuildActivityLinkHref } from './AuditTimelineView.tsx';
import {
  cacheHitPct,
  dayLabel,
  durationLabel,
  formatCostTotal,
  formatUsd,
  startLabel,
  tokenLabel,
} from './format.ts';
import { toolEntries, toolTotal } from './meta.ts';

export type LiveFindings = { count: number; href: string } | null;

// Export the reconstructed session (meta + token report + full timeline) as a
// pretty-printed JSON file — the "Download" action. Client-only (Blob + a
// transient anchor); a no-op if the DOM APIs are unavailable (SSR safety).
function downloadSession(session: ActivitySession): void {
  if (typeof document === 'undefined' || typeof URL.createObjectURL !== 'function') return;
  const blob = new Blob([JSON.stringify(session, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = `session-${session.id.slice(0, 12)}.json`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

/** The expand and download controls of a session's header. */
export function SessionActions({
  session,
  onExpand,
}: {
  session: ActivitySession;
  onExpand?: (() => void) | undefined;
}) {
  return (
    <div className="flex shrink-0 gap-1">
      {onExpand && (
        <Button
          variant="ghost"
          size="sm"
          title="Open this session in the full-width inspector"
          aria-label="Open this session in the full-width inspector"
          onClick={onExpand}
        >
          <ExpandIcon aria-hidden focusable={false} className="size-4" />
        </Button>
      )}
      <Button
        variant="ghost"
        size="sm"
        title="Export session data as JSON"
        aria-label="Export session data as JSON"
        onClick={() => {
          downloadSession(session);
        }}
      >
        <DownloadIcon aria-hidden focusable={false} className="size-4" />
      </Button>
    </div>
  );
}

/**
 * A single-line meta value: truncated to its column with the whole string on
 * hover (and exposed to assistive tech through the same `title`).
 *
 * Meta values here are unbounded — a working dir, a branch name, a session id —
 * and letting one wrap costs the pane several rows of height that the audit
 * timeline below would otherwise get. `text` is the hover/tooltip string, which
 * is the full value even when `children` renders it decorated.
 */
function MetaLine({ text, mono = false }: { text: string; mono?: boolean }) {
  return (
    <span className={cn('block truncate', mono && 'font-mono')} title={text}>
      {text}
    </span>
  );
}

/** The session's meta fields, one truncating line each. */
export function MetaGrid({
  session,
  liveFindings,
  renderedAt,
  locale,
  className = 'mt-3.5',
}: {
  session: ActivitySession;
  liveFindings: LiveFindings;
  renderedAt: number;
  locale: string;
  className?: string | undefined;
}) {
  return (
    <div
      className={cn(className, 'grid 2xl:grid-cols-4 grid-cols-3 gap-x-4 gap-y-3 [&>*]:min-w-0')}
    >
      <MetaItem label="Working dir">
        <MetaLine text={session.cwd} mono />
      </MetaItem>
      <MetaItem label="Branch">
        <MetaChips items={session.branches} mono nowrap />
      </MetaItem>
      <MetaItem label="Model">
        <MetaChips items={session.models} mono nowrap />
      </MetaItem>
      <MetaItem label="Started">
        <MetaLine
          text={`${startLabel(session.startedAt, locale)} · ${dayLabel(session.startedAt, new Date(renderedAt))}`}
        />
      </MetaItem>
      <MetaItem label="Duration">
        <MetaLine
          text={durationLabel(session.startedAt, session.endedAt, session.status, renderedAt)}
        />
      </MetaItem>
      <MetaItem label="Turns">{formatNumber(session.turns, locale)}</MetaItem>
      {/* In the Findings cell the tally is what yields when the column is
          narrow — the "enforced live" link is the actionable half and stays
          whole. */}
      <MetaItem label="Findings">
        {session.findings > 0 || liveFindings ? (
          <span className="flex items-center gap-x-1.5 overflow-hidden whitespace-nowrap">
            {session.findings > 0 && (
              <span
                className="min-w-0 shrink truncate font-semibold text-sev-critical-ink"
                title={triggeredTitle(session.findings)}
              >
                {formatNumber(session.findings, locale)} triggered
              </span>
            )}
            {session.findings > 0 && liveFindings && (
              <span className="shrink-0 text-text-3">·</span>
            )}
            {liveFindings && <LiveFindingsLink liveFindings={liveFindings} />}
          </span>
        ) : (
          <span className="text-ok-ink">None</span>
        )}
      </MetaItem>
      <MetaItem label="Egress">
        {session.shares > 0
          ? `${formatNumber(session.shares, locale)} ${session.shares === 1 ? 'destination' : 'destinations'}`
          : 'None'}
      </MetaItem>
    </div>
  );
}

export function triggeredTitle(findings: number): string {
  return `${String(findings)} triggered — detection firings across this session's transcript; the same value fires once per event it appears in`;
}

export function LiveFindingsLink({
  liveFindings,
  label = String(liveFindings.count),
}: {
  liveFindings: NonNullable<LiveFindings>;
  label?: string;
}) {
  return (
    <a
      href={liveFindings.href}
      className="inline-flex shrink-0 items-center gap-0.5 font-semibold text-sev-critical-ink underline-offset-2 hover:underline"
      title="Unique findings recorded by live enforcement — open in Findings"
    >
      {label} enforced live
      <ArrowUpRightIcon aria-hidden focusable={false} className="size-3.5" />
    </a>
  );
}

/** Token counts, cache share, estimated cost and every tool's call count. */
export function TokenBand({
  session,
  tokenReport,
  toolHref,
  locale,
}: {
  session: ActivitySession;
  tokenReport: SessionTokenReport | null;
  toolHref?: ((toolName: string) => string) | undefined;
  locale: string;
}) {
  const tools = toolEntries(session.tools);
  return (
    <div className="flex shrink-0 flex-wrap items-center gap-5 border-b border-border bg-surface-2 px-5 py-3">
      <div className="flex items-center gap-3.5">
        <span className="inline-flex items-center gap-1.5 text-ui">
          <ArrowUpIcon aria-hidden focusable={false} className="size-3.5 text-text-3" />
          <b className="font-semibold tabular-nums">{tokenLabel(session.tokens.inputTokens)}</b>
          <span className="text-text-3">in</span>
        </span>
        <span className="inline-flex items-center gap-1.5 text-ui">
          <ArrowDownIcon aria-hidden focusable={false} className="size-3.5 text-text-3" />
          <b className="font-semibold tabular-nums">{tokenLabel(session.tokens.outputTokens)}</b>
          <span className="text-text-3">out</span>
        </span>
        <span className="inline-flex items-center gap-1.5 text-ui">
          <BoltIcon aria-hidden focusable={false} className="size-3.5 text-primary" />
          <b className="font-semibold tabular-nums text-primary">
            {formatNumber(cacheHitPct(session.tokens), locale)}%
          </b>
          <span className="text-text-3">cache</span>
        </span>
        {/* Estimated cost — DERIVED at read time from the token report (token
            counts are exact truth; cost is `~$X`, or `≥ $X` when some calls
            had unknown pricing). Absent (no report passed) → hidden. */}
        {tokenReport && (
          <span className="inline-flex items-center gap-1.5 text-ui">
            <b className="font-semibold tabular-nums text-text">
              {formatCostTotal(tokenReport.estimatedCostUsd ?? 0, tokenReport.costIsPartial)}
            </b>
            <span className="text-text-3">est. cost</span>
          </span>
        )}
      </div>
      <span className="h-5 w-px bg-border" />
      <div className="flex flex-1 flex-wrap items-center gap-2 max-h-22 overflow-y-auto">
        <span className="text-xs font-semibold text-text-3">
          {formatNumber(toolTotal(session.tools), locale)}{' '}
          {toolTotal(session.tools) === 1 ? 'tool call' : 'tool calls'}
        </span>
        {tools.map((t) => (
          <ToolChip
            key={t.name}
            name={t.name}
            n={t.n}
            locale={locale}
            {...(toolHref ? { href: toolHref(t.name) } : {})}
          />
        ))}
      </div>
    </div>
  );
}

/**
 * Per-model token/cost breakdown — only when the session touched more than one
 * (provider, model); a single-model session is fully covered by the token band.
 * Each chip: model · total tokens · estimated cost.
 */
export function CostByModel({ tokenReport }: { tokenReport: SessionTokenReport | null }) {
  if (!tokenReport || tokenReport.rollups.length <= 1) return null;
  return (
    <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border bg-surface-2 px-5 py-2.5">
      <span className="text-label font-semibold uppercase tracking-wider text-text-3">
        Cost by model
      </span>
      {tokenReport.rollups.map((r) => (
        <span
          key={`${r.provider} ${r.model}`}
          className="inline-flex items-center gap-1.5 rounded-full border border-border bg-surface py-0.5 px-2 text-xs text-text-2"
        >
          <span className="font-mono text-text">{r.model}</span>
          <span className="tabular-nums text-text-3">{tokenLabel(r.totalTokens)}</span>
          <span className="tabular-nums text-text">
            {r.estimatedCostUsd !== null ? formatUsd(r.estimatedCostUsd) : '—'}
          </span>
        </span>
      ))}
    </div>
  );
}

export interface RecordProps {
  session: ActivitySession;
  locale: string;
  linkHref?: BuildActivityLinkHref;
}

export const RECORD = 'min-h-0 flex-1 overflow-y-auto px-5 py-4.5';

export function RecordedEvents({ raw, session, locale, linkHref }: RecordProps & { raw: boolean }) {
  if (!raw) {
    return (
      <AuditTimelineView
        events={session.events}
        locale={locale}
        {...(linkHref ? { linkHref } : {})}
      />
    );
  }
  if (session.events.length === 0) {
    return <WidgetEmpty message="No events recorded for this session yet" />;
  }
  return (
    <pre className="overflow-x-auto rounded-lg border border-border bg-surface-2 p-3 text-label leading-relaxed text-text-2">
      {JSON.stringify(session.events, null, 2)}
    </pre>
  );
}

const HARNESS_LOGS = 'Source: harness logs';

// Where each harness's sessions are read from: the transcript store its plugin
// reads, or Claude Desktop's own session files. A harness with no such store
// gets the generic line.
const SOURCE_LINE: Record<Harness, string> = {
  [HARNESS.ClaudeCode]: 'Source: ~/.claude/projects',
  [HARNESS.Codex]: 'Source: ~/.codex/sessions',
  [HARNESS.Antigravity]: 'Source: ~/.gemini/antigravity-cli/brain',
  [HARNESS.ClaudeDesktop]: "Imported from Claude Desktop's session files",
  [HARNESS.Cursor]: HARNESS_LOGS,
  [HARNESS.Copilot]: HARNESS_LOGS,
  [HARNESS.Windsurf]: HARNESS_LOGS,
  [HARNESS.ChatGpt]: HARNESS_LOGS,
  [HARNESS.ClaudeAi]: HARNESS_LOGS,
  [HARNESS.Api]: HARNESS_LOGS,
  [HARNESS.AiTcSdk]: HARNESS_LOGS,
};

export function Footer({
  harness,
  children,
}: {
  harness: ActivitySession['harness'];
  children?: ReactNode;
}) {
  return (
    <div className="flex shrink-0 items-center gap-2 border-t border-border px-5 py-2.5 text-xs text-text-3">
      <TerminalIcon aria-hidden focusable={false} className="size-3.5" />
      <span className="font-mono">{SOURCE_LINE[harness]}</span>
      {children}
    </div>
  );
}
