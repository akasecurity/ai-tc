import type { AuditEvent } from '@akasecurity/schema';
import { TONE_PARTS } from '@akasecurity/ui-kit';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { AuditTimelineView } from '../../src/activity/AuditTimelineView.tsx';

function event(kind: string): AuditEvent {
  return {
    id: 'ev-1',
    occurredAt: '2026-07-05T08:00:00.000Z',
    kind: kind as AuditEvent['kind'],
    title: 'An event',
    detail: 'its detail',
    tool: null,
    severity: null,
    link: null,
    targetId: null,
    internal: false,
    flagged: false,
    bodyExpired: false,
  };
}

describe('AuditTimelineView', () => {
  it.each(['a-later-kind', 'constructor'])(
    'renders an event of the unknown kind %s with a neutral node',
    (kind) => {
      const html = renderToStaticMarkup(
        <AuditTimelineView events={[event(kind)]} locale="en-US" />,
      );
      expect(html).toContain('An event');
      expect(html).toContain('its detail');
      expect(html).toContain(TONE_PARTS.neutral.fill);
      expect(html).toContain('<svg');
    },
  );
});
