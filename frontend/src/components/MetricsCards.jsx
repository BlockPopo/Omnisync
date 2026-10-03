const numberFormatter = new Intl.NumberFormat('en-US')

const METRIC_CARDS = [
  {
    key: 'total_events',
    label: '총 수집된 이벤트',
    caption: 'Total Events',
    accent: 'text-cyan-300',
    glow: 'from-cyan-500/15',
    describe: () => '최근 수집 윈도우 기준',
  },
  {
    key: 'blocked_threats',
    label: '차단된 위협',
    caption: 'Blocked Threats',
    accent: 'text-rose-400',
    glow: 'from-rose-500/15',
    describe: (metrics) => {
      if (!metrics.total_events) return '차단율 -'
      return `차단율 ${((metrics.blocked_threats / metrics.total_events) * 100).toFixed(1)}%`
    },
  },
  {
    key: 'active_alerts',
    label: '활성 중요 알람',
    caption: 'Active Alerts',
    accent: 'text-amber-300',
    glow: 'from-amber-500/15',
    describe: (metrics) => (metrics.active_alerts > 0 ? '즉시 대응 필요' : '대응 대기 알람 없음'),
  },
]

function MetricCard({ card, metrics }) {
  const value = metrics?.[card.key]
  const isAlerting = card.key === 'active_alerts' && value > 0

  return (
    <article
      className={`relative overflow-hidden rounded-lg border bg-slate-800/50 px-5 py-4 backdrop-blur ${
        isAlerting ? 'border-amber-500/40' : 'border-slate-700'
      }`}
    >
      <div className={`pointer-events-none absolute inset-0 bg-gradient-to-br ${card.glow} to-transparent`} />
      <div className="relative flex items-start justify-between">
        <div>
          <p className="text-sm font-medium text-slate-300">{card.label}</p>
          <p className="text-[11px] uppercase tracking-wider text-slate-500">{card.caption}</p>
        </div>
        {isAlerting && <span className="mt-1 h-2 w-2 animate-pulse rounded-full bg-amber-400" />}
      </div>
      <p className={`relative mt-3 font-mono text-3xl font-bold tabular-nums ${card.accent}`}>
        {value === undefined ? '—' : numberFormatter.format(value)}
      </p>
      <p className="relative mt-1 text-xs text-slate-500">{metrics ? card.describe(metrics) : '집계 대기 중'}</p>
    </article>
  )
}

function MetricsCards({ metrics }) {
  return (
    <div className="grid gap-4 sm:grid-cols-3">
      {METRIC_CARDS.map((card) => (
        <MetricCard key={card.key} card={card} metrics={metrics} />
      ))}
    </div>
  )
}

export default MetricsCards
