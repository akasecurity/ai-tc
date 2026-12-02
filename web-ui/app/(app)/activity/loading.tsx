import {
  CompactStatStripSkeleton,
  MasterDetailSkeleton,
  PageHeadSkeleton,
} from '../../components/skeletons';

export default function Loading() {
  return (
    <div aria-busy className="flex min-h-full flex-col p-6 min-[820px]:h-full min-[820px]:min-h-0">
      <PageHeadSkeleton actions />
      {/* Token usage is a chip inside the PageHead actions, not a card of its
          own — so the strip is the only band above the session master/detail. */}
      <CompactStatStripSkeleton />
      <MasterDetailSkeleton stacksBelowNarrow />
    </div>
  );
}
