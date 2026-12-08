import { Skeleton } from '@akasecurity/ui-kit';

import { CardSkeleton, PageHeadSkeleton } from '../../components/skeletons';

// The page's shape on load: the head, the sub-navigation's column and the one
// section shown beside it, which fills the rest of the width.
const NAV_GROUPS = [4, 2, 2, 1, 1] as const;

export default function Loading() {
  return (
    <div aria-busy className="p-6">
      <PageHeadSkeleton />
      <div className="flex flex-col gap-6 md:flex-row md:items-start">
        <div className="flex shrink-0 flex-col gap-4 md:w-56">
          {NAV_GROUPS.map((rows, group) => (
            <div key={group} className="flex flex-col gap-1.5">
              <Skeleton className="h-3 w-20" />
              {Array.from({ length: rows }, (_, row) => (
                <Skeleton key={row} className="h-6 w-full" />
              ))}
            </div>
          ))}
        </div>
        <div className="flex min-w-0 flex-1 flex-col gap-2">
          <Skeleton className="h-3 w-24" />
          <CardSkeleton className="h-58 rounded-xl" />
        </div>
      </div>
    </div>
  );
}
