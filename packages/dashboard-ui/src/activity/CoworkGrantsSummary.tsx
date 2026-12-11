// What a Claude Desktop Cowork session was granted: folders, connectors, egress
// domains, tools and MCP servers, plugins, plus its model and permission mode. Every
// value is user data and renders as plain text, truncated with the full string
// on hover.
import type { CoworkGrants } from '@akasecurity/schema';

import { formatDateTime } from '../lib/dateFormat.ts';
import { SectionLabel } from '../shared/DetailFields.tsx';

const OBSERVED_AT: Intl.DateTimeFormatOptions = {
  dateStyle: 'medium',
  timeStyle: 'short',
};

function Entries({ items }: { items: readonly string[] }) {
  if (items.length === 0) return <span className="text-ui text-text-3">None</span>;
  return (
    <ul className="flex flex-col gap-1">
      {items.map((item, index) => (
        <li
          key={`${String(index)}:${item}`}
          title={item}
          className="min-w-0 truncate font-mono text-xs text-text-2"
        >
          {item}
        </li>
      ))}
    </ul>
  );
}

function Section({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <SectionLabel>{label}</SectionLabel>
      {children}
    </div>
  );
}

export function CoworkGrantsSummary({ grants, locale }: { grants: CoworkGrants; locale: string }) {
  const connectors = grants.connectors.map((c) => (c.url ? `${c.name} · ${c.url}` : c.name));
  const toolsAndServers = [...grants.tools, ...grants.mcpServers];
  const observed = Date.parse(grants.observedAt);
  return (
    <section
      aria-label="Cowork grants"
      className="shrink-0 border-b border-border bg-surface-2 px-5 py-3"
    >
      <div className="grid grid-cols-2 gap-x-4 gap-y-3 2xl:grid-cols-5 [&>*]:min-w-0">
        <Section label="Folders">
          <Entries items={grants.folders} />
        </Section>
        <Section label="Connectors">
          <Entries items={connectors} />
        </Section>
        <Section label="Allowed domains">
          <Entries items={grants.allowedDomains} />
        </Section>
        <Section label="Tools & MCP servers">
          <Entries items={toolsAndServers} />
        </Section>
        <Section label="Plugins">
          <Entries items={grants.plugins} />
        </Section>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-text-3">
        <span>
          Model <span className="font-mono text-text-2">{grants.model ?? 'Unknown'}</span>
        </span>
        <span>
          Permission mode{' '}
          <span className="font-mono text-text-2">{grants.permissionMode ?? 'Unknown'}</span>
        </span>
        {!Number.isNaN(observed) && (
          <span>Observed {formatDateTime(observed, locale, OBSERVED_AT)}</span>
        )}
      </div>
    </section>
  );
}
