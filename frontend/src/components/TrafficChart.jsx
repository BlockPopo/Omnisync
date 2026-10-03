import { memo } from 'react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'

const SERIES = [
  { key: 'total', label: 'Total Events', stroke: '#22d3ee', fill: '#0891b2', swatch: 'bg-cyan-400' },
  { key: 'blocked', label: 'Blocked', stroke: '#f43f5e', fill: '#e11d48', swatch: 'bg-rose-500' },
]
const SWATCH_BY_KEY = Object.fromEntries(SERIES.map((series) => [series.key, series.swatch]))
const GRID_STROKE = '#334155'
const AXIS_TICK = { fill: '#64748b', fontSize: 11, fontFamily: 'ui-monospace, monospace' }
const CHART_MARGIN = { top: 4, right: 8, bottom: 0, left: -16 }
const X_AXIS_LINE = { stroke: GRID_STROKE }
const TOOLTIP_CURSOR = { stroke: '#475569', strokeWidth: 1 }
const ACTIVE_DOT_BY_KEY = Object.fromEntries(
  SERIES.map((series) => [series.key, { r: 3, strokeWidth: 0, fill: series.stroke }]),
)
const EMPTY_TREND = []

function TrafficTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null

  return (
    <div className="rounded-md border border-slate-700 bg-slate-900/95 px-3 py-2 text-xs shadow-lg shadow-black/40">
      <p className="mb-1 font-mono text-slate-400">{label}</p>
      {payload.map((entry) => (
        <p key={entry.dataKey} className="flex items-center justify-between gap-4">
          <span className="flex items-center gap-1.5 text-slate-300">
            <span className={`h-2 w-2 rounded-full ${SWATCH_BY_KEY[entry.dataKey]}`} />
            {entry.name}
          </span>
          <span className="font-mono font-semibold text-slate-100">{entry.value}</span>
        </p>
      ))}
    </div>
  )
}

function ChartLegend({ latestPoint }) {
  return (
    <div className="flex items-center gap-4 text-xs">
      {SERIES.map((series) => (
        <span key={series.key} className="flex items-center gap-1.5 text-slate-400">
          <span className={`h-0.5 w-4 rounded-full ${series.swatch}`} />
          {series.label}
          <span className="font-mono text-slate-200">{latestPoint?.[series.key] ?? 0}/s</span>
        </span>
      ))}
    </div>
  )
}

const TOOLTIP_CONTENT = <TrafficTooltip />

function TrafficChart({ trend = EMPTY_TREND }) {
  const latestPoint = trend.at(-1)

  return (
    <section className="w-full min-w-0 rounded-lg border border-slate-700 bg-transparent px-4 pb-3 pt-4 sm:px-5">
      <header className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">Real-time Traffic</h2>
          <p className="text-[11px] text-slate-500">최근 {trend.length}초 · 초당 이벤트 수</p>
        </div>
        <ChartLegend latestPoint={latestPoint} />
      </header>

      <div className="h-56">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={trend} margin={CHART_MARGIN}>
            <defs>
              {SERIES.map((series) => (
                <linearGradient key={series.key} id={`traffic-fill-${series.key}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={series.fill} stopOpacity={0.45} />
                  <stop offset="100%" stopColor={series.fill} stopOpacity={0} />
                </linearGradient>
              ))}
            </defs>
            <CartesianGrid stroke={GRID_STROKE} strokeDasharray="3 3" strokeWidth={0.5} vertical={false} />
            <XAxis dataKey="time" tick={AXIS_TICK} tickLine={false} axisLine={X_AXIS_LINE} minTickGap={40} />
            <YAxis allowDecimals={false} tick={AXIS_TICK} tickLine={false} axisLine={false} width={40} />
            <Tooltip content={TOOLTIP_CONTENT} cursor={TOOLTIP_CURSOR} />
            {SERIES.map((series) => (
              <Area
                key={series.key}
                type="monotone"
                dataKey={series.key}
                name={series.label}
                stroke={series.stroke}
                strokeWidth={1.75}
                fill={`url(#traffic-fill-${series.key})`}
                isAnimationActive={false}
                dot={false}
                activeDot={ACTIVE_DOT_BY_KEY[series.key]}
              />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </section>
  )
}

export default memo(TrafficChart)
