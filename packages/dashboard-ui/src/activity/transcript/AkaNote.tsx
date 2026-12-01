'use client';
import type { ActionTaken, Severity, TranscriptFinding } from '@akasecurity/schema';
import { Button, cn, type Tone, TONE_PARTS } from '@akasecurity/ui-kit';
import { useState } from 'react';

import type { IconComponent } from '../../lib/icons.ts';
import { formatNumber } from '../../lib/numberFormat.ts';
import {
  AlertIcon,
  ArrowUpRightIcon,
  CheckCircleIcon,
  EyeIcon,
  InfoIcon,
  RedactIcon,
  ShieldCheckIcon,
  SlashCircleIcon,
} from '../../shared/icons.tsx';
import type { BuildActivityLinkHref } from '../AuditTimelineView.tsx';
import { noteOf, type NoteTone } from './model.ts';
import { TEXT_BUTTON } from './parts.tsx';

const TONE_META: Record<NoteTone, { tone: Tone; icon: IconComponent }> = {
  blocked: { tone: 'critical', icon: SlashCircleIcon },
  masked: { tone: 'medium', icon: RedactIcon },
  warned: { tone: 'high', icon: AlertIcon },
  logged: { tone: 'primary', icon: EyeIcon },
  allowed: { tone: 'neutral', icon: CheckCircleIcon },
};

const MAX_NOTES = 3;

// Strongest first.
const ACTION_ORDER: readonly ActionTaken[] = ['block', 'redact', 'warn', 'log', 'allow'];
const SEVERITY_ORDER: readonly Severity[] = ['critical', 'high', 'medium', 'low'];

function rank<T>(order: readonly T[], value: T): number {
  const at = order.indexOf(value);
  return at < 0 ? order.length : at;
}

function byStrength(a: TranscriptFinding, b: TranscriptFinding): number {
  return (
    rank(ACTION_ORDER, a.action) - rank(ACTION_ORDER, b.action) ||
    rank(SEVERITY_ORDER, a.severity) - rank(SEVERITY_ORDER, b.severity)
  );
}

/** What AKA did about one finding on a step. */
export function AkaNote({ finding, href }: { finding: TranscriptFinding; href: string | null }) {
  // An action with no entry is shown by its own name.
  const note = noteOf(finding.action) as ReturnType<typeof noteOf> | undefined;
  const { tone, icon: Icon } = note
    ? TONE_META[note.tone]
    : { tone: 'neutral' as const, icon: InfoIcon };
  const { fill, text } = TONE_PARTS[tone];
  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 font-ui text-xs text-text-2">
      <span
        data-slot="aka-note-label"
        className={cn(
          'inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-semibold',
          fill,
          text,
        )}
      >
        <Icon aria-hidden focusable={false} className="size-3 shrink-0" />
        {note?.label ?? finding.action}
      </span>
      <span className="min-w-0 wrap-anywhere">{`${finding.name} · ${finding.severity}`}</span>
      {href !== null && (
        <Button
          asChild
          variant="link"
          tone="primary"
          className="text-xs focus-visible:outline-hidden"
        >
          <a href={href}>
            Open finding
            <ArrowUpRightIcon aria-hidden focusable={false} />
          </a>
        </Button>
      )}
    </div>
  );
}

function ExceptionNote() {
  return (
    <div className="flex items-center gap-1.5 font-ui text-xs text-text-2">
      <ShieldCheckIcon aria-hidden focusable={false} className="size-3 shrink-0" />
      An exception applied to this step.
    </div>
  );
}

/** Every note on one step. Renders nothing for a step that has none. */
export function AkaNotes({
  findings,
  exceptionApplied,
  linkHref,
  locale,
}: {
  findings: readonly TranscriptFinding[];
  exceptionApplied: boolean;
  linkHref?: BuildActivityLinkHref;
  locale: string;
}) {
  const [expanded, setExpanded] = useState(false);
  const total = findings.length + (exceptionApplied ? 1 : 0);
  if (total === 0) return null;
  const limit = expanded ? total : MAX_NOTES;
  const shown = [...findings].sort(byStrength).slice(0, limit);
  return (
    <div className="flex flex-col items-start gap-1">
      <ul aria-label="AKA notes" className="flex flex-col gap-1">
        {shown.map((finding) => (
          <li key={finding.findingId}>
            <AkaNote finding={finding} href={linkHref?.('detections', finding.findingId) ?? null} />
          </li>
        ))}
        {exceptionApplied && shown.length < limit && (
          <li>
            <ExceptionNote />
          </li>
        )}
      </ul>
      {total > MAX_NOTES && (
        <button
          type="button"
          aria-expanded={expanded}
          className={TEXT_BUTTON}
          onClick={() => {
            setExpanded((v) => !v);
          }}
        >
          {expanded ? 'Show fewer' : `+${formatNumber(total - MAX_NOTES, locale)} more`}
        </button>
      )}
    </div>
  );
}
