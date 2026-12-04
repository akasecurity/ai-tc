import { SETTINGS_SECTIONS } from '@akasecurity/dashboard-ui';
import { describe, expect, it, vi } from 'vitest';

// Updates is a section of the Settings page; the old route sends a link there.
const navigation = vi.hoisted(() => ({ to: [] as string[] }));
vi.mock('next/navigation', () => ({
  redirect: (to: string) => {
    navigation.to.push(to);
    throw new Error('NEXT_REDIRECT');
  },
}));

const { default: UpdatesPage } = await import('../../app/(app)/updates/page.tsx');

describe('the /updates route', () => {
  it('redirects to the Updates section of the Settings page', () => {
    expect(() => UpdatesPage()).toThrow('NEXT_REDIRECT');
    expect(navigation.to).toEqual(['/settings#updates']);
    // The fragment names a section the Settings page knows; any other falls
    // back to the default section.
    const fragment = navigation.to[0]?.split('#')[1];
    expect(SETTINGS_SECTIONS.map((section) => section.id)).toContain(fragment);
  });
});
