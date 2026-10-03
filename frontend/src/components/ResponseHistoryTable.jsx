import { memo } from 'react'
import { Link } from 'react-router-dom'
import { formatReplayTime, parseTimestamp } from '../utils/replayTime.js'

const COLUMNS = ['Response ID', '차단 시각', 'Source IP', 'Playbook', 'Trigger', 'Status']

function formatResolvedAt(timestamp) {
  const epochMs = parseTimestamp(timestamp)
  return Number.isFinite(epochMs) ? formatReplayTime(epochMs) : timestamp
}

function TriggerSummary({ peakCount, vendors }) {
  if (!peakCount && vendors.length === 0) return <span className="text-slate-600">—</span>
  return (
    <span className="text-xs text-slate-400">
      {peakCount ? <span className="font-mono text-rose-300">×{peakCount}</span> : null}
      {peakCount && vendors.length > 0 ? ' · ' : null}
      {vendors.join(' · ')}
    </span>
  )
}

function ResponseHistoryTable({ history, isLoading, error }) {
  const emptyMessage = isLoading
    ? '대응 이력을 불러오는 중...'
    : error
      ? `대응 이력을 불러오지 못했습니다: ${error}`
      : '아직 실행된 차단 대응이 없습니다.'

  return (
    <section aria-labelledby="response-history-title" className="min-w-0 rounded-lg border border-slate-700 bg-slate-800/50">
      <header className="flex items-center justify-between border-b border-slate-700 px-5 py-3">
        <h2 id="response-history-title" className="text-sm font-semibold text-slate-200">
          차단 완료 이력 (Resolved)
        </h2>
        <span className="font-mono text-xs text-slate-500">{history.length} records</span>
      </header>
      <div className="relative max-h-[calc(100vh-16rem)] w-full overflow-auto">
        <table className="w-full min-w-[48rem] text-left text-sm">
          <caption className="sr-only">SOAR 차단 대응 이력 (최신순)</caption>
          <thead className="sticky top-0 bg-slate-800 text-xs uppercase tracking-wider text-slate-400">
            <tr>
              {COLUMNS.map((column) => (
                <th key={column} scope="col" className="border-b border-slate-700 px-5 py-3 font-semibold">
                  {column}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-700">
            {history.length === 0 && (
              <tr>
                <td colSpan={COLUMNS.length} className={`px-5 py-10 text-center ${error ? 'text-rose-400' : 'text-slate-500'}`}>
                  {emptyMessage}
                </td>
              </tr>
            )}
            {history.map((record) => (
              <tr key={record.response_id} className="transition-colors duration-150 hover:bg-slate-800/60">
                <td className="whitespace-nowrap px-5 py-3 font-mono text-xs text-cyan-300">{record.response_id}</td>
                <td className="whitespace-nowrap px-5 py-3 font-mono text-xs">{formatResolvedAt(record.resolved_at)}</td>
                <td className="whitespace-nowrap px-5 py-3">
                  <Link
                    to={`/logs?ip=${encodeURIComponent(record.ip)}`}
                    className="rounded font-mono text-slate-200 underline-offset-4 transition-colors duration-200 hover:text-cyan-200 hover:underline"
                  >
                    {record.ip}
                  </Link>
                </td>
                <td className="whitespace-nowrap px-5 py-3 text-slate-300">{record.playbook}</td>
                <td className="whitespace-nowrap px-5 py-3">
                  <TriggerSummary peakCount={record.peak_count} vendors={record.vendors ?? []} />
                </td>
                <td className="whitespace-nowrap px-5 py-3">
                  <span className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500/10 px-2 py-0.5 text-xs font-semibold uppercase text-emerald-400 ring-1 ring-inset ring-emerald-500/30">
                    <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                    {record.status}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

export default memo(ResponseHistoryTable)
