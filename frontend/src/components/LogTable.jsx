import { memo, useMemo } from 'react'
import ActionBadge from './ActionBadge.jsx'

const TABLE_COLUMNS = ['Event ID', 'Timestamp', 'Vendor', 'Source IP', 'Action', 'Details', 'Analysis']
const DEFAULT_EMPTY_MESSAGE = '표시할 이벤트가 없습니다.'
const PREVIEW_FIELD_COUNT = 3
const PREVIEW_FIELD_PRIORITY = {
  FortiGate: ['threat_name', 'severity', 'action_reason', 'app', 'dest_port', 'protocol'],
  Apache: ['status_code', 'method', 'uri', 'user_agent'],
  'MS-Exchange': ['subject', 'sender', 'attachment_name', 'spam_score'],
}

function previewEntries(vendor, details) {
  const entries = Object.entries(details ?? {}).filter(([, value]) => value !== '' && value != null)
  const priority = PREVIEW_FIELD_PRIORITY[vendor] ?? []
  const rank = (key) => {
    const index = priority.indexOf(key)
    return index === -1 ? priority.length : index
  }
  const ranked = [...entries].sort((left, right) => rank(left[0]) - rank(right[0]))
  return {
    shown: ranked.slice(0, PREVIEW_FIELD_COUNT),
    hasMore: entries.length > PREVIEW_FIELD_COUNT,
  }
}

function DetailsPreview({ vendor, details }) {
  const { shown, hasMore } = previewEntries(vendor, details)
  if (shown.length === 0) return <span className="text-slate-600">—</span>

  const summary = shown.map(([key, value]) => `${key}: ${value}`).join(' · ')
  return (
    <p className="line-clamp-2 max-w-xs break-all text-xs leading-5 text-slate-400" title="전체 로그는 분석 모달의 Raw Log Data에서 확인">
      {summary}
      {hasMore ? ' …' : ''}
    </p>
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
      <td className="max-w-xs px-4 py-3">
        <DetailsPreview vendor={log.Vendor} details={log.Details} />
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

function LogTable({ logs, onAnalyze, emptyMessage = DEFAULT_EMPTY_MESSAGE, heightClassName = 'max-h-[32rem]' }) {
  const newestFirstLogs = useMemo(() => [...logs].reverse(), [logs])

  return (
    <div className={`relative w-full min-w-0 overflow-auto rounded-lg border border-slate-700 ${heightClassName}`}>
      <table className="w-full min-w-[60rem] text-left text-sm">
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
                {emptyMessage}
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
