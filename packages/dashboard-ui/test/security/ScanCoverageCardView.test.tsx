import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { ScanCoverageCardView } from '../../src/security/ScanCoverageCardView.tsx';

const providers = [
  { provider: 'claudecode' as const, coverage: 100, supported: true },
  { provider: 'api' as const, coverage: 0, supported: false },
];

describe('ScanCoverageCardView', () => {
  it('shows a percentage for a supported row and Soon for an unsupported one', () => {
    const html = renderToStaticMarkup(
      <ScanCoverageCardView providers={providers} isLoading={false} error={null} />,
    );
    expect(html).toContain('aria-label="Claude Code coverage"');
    expect(html).toContain('100%');
    expect(html).not.toContain('aria-label="Anthropic API coverage"');
    expect(html).toContain('Soon');
    expect(html).not.toContain('<section');
  });

  it('lists each section under its title, after the providers', () => {
    const html = renderToStaticMarkup(
      <ScanCoverageCardView
        providers={providers}
        sections={[
          {
            title: 'More surfaces',
            rows: [
              {
                id: 'one',
                label: 'Surface one',
                short: 'S1',
                color: 'var(--color-mark-neutral)',
                coverage: 65,
                supported: true,
              },
            ],
          },
        ]}
        isLoading={false}
        error={null}
      />,
    );
    expect(html).toContain('aria-label="More surfaces"');
    expect(html).toContain('aria-label="Surface one coverage"');
    expect(html).toContain('65%');
    expect(html.indexOf('Claude Code')).toBeLessThan(html.indexOf('More surfaces'));
  });
});
