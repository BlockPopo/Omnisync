import { memo, useMemo } from 'react'
import { Link } from 'react-router-dom'
import ActionBadge from './ActionBadge.jsx'
import { formatReplayTime, parseTimestamp } from '../utils/replayTime.js'

const RECENT_LOG_LIMIT = 10
const COLUMNS = ['Time', 'Vendor', 'Source IP', 'Action']

function formatLogTime(timestamp) {
  const epochMs = parseTimestamp(timestamp)
  return Number.isFinite(epochMs) ? formatReplayTime(epochMs) : timestamp
}

function RecentLogsTable({ logs }) {
  const recentLogs = useMemo(() => logs.slice(-RECENT_LOG_LIMIT).reverse(), [logs])

  return (
    <section aria-labelledby="recent-logs-title" className="min-w-0 rounded-lg border border-slate-700 bg-slate-800/50">
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-700 px-5 py-3">
        <h2 id="recent-logs-title" className="text-sm font-semibold uppercase tracking-wider text-slate-300">
          최근 발생 로그 <span className="font-mono text-slate-500">({recentLogs.length})</span>
        </h2>
        <Link
          to="/logs"
          className="rounded text-xs font-semibold text-cyan-300 transition-colors duration-200 hover:text-cyan-200"
        >
          전체 로그 분석 →
        </Link>
      </header>
      <div className="relative w-full overflow-x-auto">
        <table className="w-full min-w-[32rem] text-left text-sm">
          <caption className="sr-only">최근 발생한 보안 이벤트 {RECENT_LOG_LIMIT}건 (최신순)</caption>
          <thead className="text-[11px] uppercase tracking-wider text-slate-500">
            <tr>
              {COLUMNS.map((column) => (
                <th key={column} scope="col" className="px-5 py-2 font-semibold">
                  {column}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-700/60">
            {recentLogs.map((log) => (
              <tr key={log.Event_ID} className="transition-colors duration-150 hover:bg-slate-800/60">
                <td className="whitespace-nowrap px-5 py-2 font-mono text-xs text-slate-400">{formatLogTime(log.Timestamp)}</td>
                <td className="whitespace-nowrap px-5 py-2">{log.Vendor}</td>
                <td className="whitespace-nowrap px-5 py-2 font-mono">{log.Source_IP}</td>
                <td className="whitespace-nowrap px-5 py-2">
                  <ActionBadge action={log.Action} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

export default memo(RecentLogsTable)
