import { redirect } from 'next/navigation';

export const dynamic = 'force-dynamic';

// Updates is a section of the Settings page; an old link lands on it there.
export default function UpdatesPage(): never {
  redirect('/settings#updates');
}
