import type { CoworkGrants } from '@akasecurity/schema';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { CoworkGrantsSummary } from '../../src/activity/CoworkGrantsSummary.tsx';

function grants(over: Partial<CoworkGrants> = {}): CoworkGrants {
  return {
    folders: ['/Users/dev/notes', '/Users/dev/research'],
    connectors: [{ name: 'Calendar', url: 'https://cal.example.com' }, { name: 'Drive' }],
    allowedDomains: ['example.com', 'docs.example.org'],
    model: 'claude-opus-5',
    permissionMode: 'acceptEdits',
    tools: ['Read', 'Write'],
    mcpServers: ['files'],
    plugins: [],
    observedAt: '2026-07-05T08:00:00.000Z',
    ...over,
  };
}

const render = (g: CoworkGrants) =>
  renderToStaticMarkup(<CoworkGrantsSummary grants={g} locale="en-US" />);

describe('CoworkGrantsSummary', () => {
  it('renders every folder, connector, domain, tool and server', () => {
    const html = render(grants());
    for (const text of [
      'Folders',
      'Connectors',
      'Allowed domains',
      'Tools &amp; MCP servers',
      '/Users/dev/notes',
      '/Users/dev/research',
      'Calendar',
      'Drive',
      'example.com',
      'docs.example.org',
      'Read',
      'Write',
      'files',
      'claude-opus-5',
      'acceptEdits',
    ]) {
      expect(html).toContain(text);
    }
  });

  it('renders the plugins it was granted, and None for none', () => {
    const html = render(grants({ plugins: ['notion-sync', 'slack-tools'] }));
    expect(html).toContain('Plugins');
    expect(html).toContain('notion-sync');
    expect(html).toContain('slack-tools');
    const none = render(grants({ plugins: [] }));
    expect(none).toMatch(/Plugins<\/[^>]+>(?:<[^>]+>)*None/);
  });

  it('renders user data as plain text, never as links', () => {
    expect(render(grants())).not.toContain('<a ');
  });

  it('says None for an empty list', () => {
    const html = render(grants({ folders: [], allowedDomains: [] }));
    expect(html.match(/None/g)?.length).toBeGreaterThanOrEqual(2);
  });

  it('gives a long path a title tooltip', () => {
    const long = `/Users/dev/${'deep/'.repeat(30)}end`;
    expect(render(grants({ folders: [long] }))).toContain(`title="${long}"`);
  });
});
