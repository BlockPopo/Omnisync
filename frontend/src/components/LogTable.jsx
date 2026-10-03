import { memo, useMemo } from 'react'

const TABLE_COLUMNS = ['Event ID', 'Timestamp', 'Vendor', 'Source IP', 'Action', 'Details', 'Analysis']

const THREAT_BADGE_ACTIONS = new Set(['blocked', 'dropped', 'denied', 'quarantined'])
const SAFE_BADGE_ACTIONS = new Set(['allowed', 'accepted', 'passed', 'delivered'])

function getActionBadgeStyle(action) {
  if (THREAT_BADGE_ACTIONS.has(action)) return 'bg-rose-500/10 text-rose-400 ring-rose-500/30'
  if (SAFE_BADGE_ACTIONS.has(action)) return 'bg-emerald-500/10 text-emerald-400 ring-emerald-500/30'
  return 'bg-slate-500/10 text-slate-400 ring-slate-500/30'
}

function ActionBadge({ action }) {
  return (
    <span
      className={`inline-flex rounded-md px-2 py-0.5 text-xs font-semibold uppercase ring-1 ring-inset ${getActionBadgeStyle(action)}`}
    >
      {action}
    </span>
  )
}

function DetailsList({ details }) {
  return (
    <dl className="space-y-0.5">
      {Object.entries(details ?? {}).map(([key, value]) => (
        <div key={key} className="flex gap-2">
          <dt className="shrink-0 text-slate-500">{key}:</dt>
          <dd className="break-words font-mono text-slate-300">{String(value)}</dd>
        </div>
      ))}
    </dl>
  )
}

const LogRow = memo(function LogRow({ log, onAnalyze }) {
  return (
    <tr className="transition-colors duration-150 hover:bg-slate-800/50">
      <td className="whitespace-nowrap px-4 py-3 font-mono text-cyan-300">{log.Event_ID}</td>
      <td className="whitespace-nowrap px-4 py-3 font-mono">{log.Timestamp}</td>
      <td className="whitespace-nowrap px-4 py-3">{log.Vendor}</td>
      <td className="whitespace-nowrap px-4 py-3 font-mono">{log.Source_IP}</td>
      <td className="whitespace-nowrap px-4 py-3">
        <ActionBadge action={log.Action} />
      </td>
      <td className="min-w-80 px-4 py-3">
        <DetailsList details={log.Details} />
      </td>
      <td className="whitespace-nowrap px-4 py-3 text-right">
        <button
          type="button"
          onClick={() => onAnalyze(log)}
          aria-label={`${log.Event_ID} 페이로드 분석`}
          className="rounded-md border border-cyan-500/40 px-3 py-1 text-xs font-semibold text-cyan-300 transition-colors duration-200 hover:border-cyan-400 hover:bg-cyan-500/10 hover:text-cyan-200 active:bg-cyan-500/20"
        >
          분석
        </button>
      </td>
    </tr>
  )
})

function LogTable({ logs, onAnalyze }) {
  const newestFirstLogs = useMemo(() => [...logs].reverse(), [logs])

  return (
    <div className="max-h-[32rem] overflow-auto rounded-lg border border-slate-700">
      <table className="w-full text-left text-sm">
        <caption className="sr-only">정규화된 보안 이벤트 로그 (최신순)</caption>
        <thead className="sticky top-0 z-10 bg-slate-800 text-xs uppercase tracking-wider text-slate-400">
          <tr>
            {TABLE_COLUMNS.map((column) => (
              <th key={column} scope="col" className="border-b border-slate-700 px-4 py-3 font-semibold">
                {column}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-700">
          {logs.length === 0 && (
            <tr>
              <td colSpan={TABLE_COLUMNS.length} className="px-4 py-8 text-center text-slate-500">
                현재 리플레이 시점 이전에 발생한 이벤트가 없습니다.
              </td>
            </tr>
          )}
          {newestFirstLogs.map((log) => (
            <LogRow key={log.Event_ID} log={log} onAnalyze={onAnalyze} />
          ))}
        </tbody>
      </table>
    </div>
  )
}

export default memo(LogTable)
