import { Skeleton } from '@akasecurity/ui-kit';

import { MasterDetailSkeleton } from '../../components/skeletons';

export default function Loading() {
  return (
    <div aria-busy className="flex min-h-full flex-col p-6 min-[820px]:h-full min-[820px]:min-h-0">
      {/* The page head is one row: title, today's counts, token usage and range. */}
      <div className="flex items-center gap-5 pb-3">
        <Skeleton className="h-7 w-24" />
        <Skeleton className="h-5 w-96 max-w-full" />
        <Skeleton className="ml-auto h-8 w-60" />
      </div>
      <MasterDetailSkeleton stacksBelowNarrow />
    </div>
  );
}
