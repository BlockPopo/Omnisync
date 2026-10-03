const SKELETON_BAR_HEIGHTS = ['h-1/3', 'h-1/2', 'h-2/5', 'h-3/5', 'h-1/2', 'h-2/3', 'h-2/5', 'h-1/2', 'h-3/5', 'h-1/3', 'h-1/2', 'h-2/5']

function TrafficChartSkeleton() {
  return (
    <section
      aria-busy="true"
      aria-label="트래픽 차트 로딩 중"
      className="w-full rounded-lg border border-slate-700 bg-transparent px-5 pb-3 pt-4"
    >
      <header className="mb-3 flex items-center justify-between">
        <div className="space-y-1.5">
          <div className="h-3.5 w-36 animate-pulse rounded bg-slate-700/60" />
          <div className="h-2.5 w-24 animate-pulse rounded bg-slate-800" />
        </div>
        <div className="h-3 w-40 animate-pulse rounded bg-slate-800" />
      </header>
      <div className="flex h-56 items-end gap-2 border-b border-slate-800 pb-1">
        {SKELETON_BAR_HEIGHTS.map((heightClass, index) => (
          <div key={index} className={`flex-1 animate-pulse rounded-t bg-slate-800/80 ${heightClass}`} />
        ))}
      </div>
      <p className="mt-2 text-center text-[11px] text-slate-600">차트 모듈을 불러오는 중...</p>
    </section>
  )
}

export default TrafficChartSkeleton
