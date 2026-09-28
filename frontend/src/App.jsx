import { useEffect, useState } from 'react'

const LOGS_API_URL = 'http://127.0.0.1:8000/api/logs'

const TABLE_COLUMNS = ['Event ID', 'Timestamp', 'Vendor', 'Source IP', 'Action', 'Details']

const THREAT_ACTIONS = new Set(['blocked', 'dropped', 'denied'])
const SAFE_ACTIONS = new Set(['allowed', 'accepted', 'passed'])

function getActionBadgeStyle(action) {
  if (THREAT_ACTIONS.has(action)) return 'bg-rose-500/10 text-rose-400 ring-rose-500/30'
  if (SAFE_ACTIONS.has(action)) return 'bg-emerald-500/10 text-emerald-400 ring-emerald-500/30'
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

function LogTable({ logs }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-slate-700">
      <table className="w-full text-left text-sm">
        <thead className="bg-slate-800 text-xs uppercase tracking-wider text-slate-400">
          <tr>
            {TABLE_COLUMNS.map((column) => (
              <th key={column} className="border-b border-slate-700 px-4 py-3 font-semibold">
                {column}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-700">
          {logs.map((log) => (
            <tr key={log.Event_ID} className="transition-colors hover:bg-slate-800/50">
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
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function StatusMessage({ children, tone = 'text-slate-400' }) {
  return (
    <div className="flex flex-1 items-center justify-center">
      <p className={`text-lg ${tone}`}>{children}</p>
    </div>
  )
}

function App() {
  const [logs, setLogs] = useState([])
  const [isLoading, setIsLoading] = useState(true)
  const [error, setError] = useState(null)

  useEffect(() => {
    const controller = new AbortController()

    const fetchLogs = async () => {
      try {
        const response = await fetch(LOGS_API_URL, { signal: controller.signal })
        if (!response.ok) throw new Error(`HTTP ${response.status}`)
        setLogs(await response.json())
        setError(null)
      } catch (fetchError) {
        if (fetchError.name === 'AbortError') return
        setError(fetchError.message)
      } finally {
        if (!controller.signal.aborted) setIsLoading(false)
      }
    }

    fetchLogs()
    return () => controller.abort()
  }, [])

  const renderContent = () => {
    if (isLoading) return <StatusMessage>위협 데이터를 동기화 중입니다...</StatusMessage>
    if (error) {
      return (
        <StatusMessage tone="text-rose-400">
          로그 데이터를 불러오지 못했습니다: {error}
        </StatusMessage>
      )
    }
    if (logs.length === 0) return <StatusMessage>수집된 이벤트가 없습니다.</StatusMessage>
    return <LogTable logs={logs} />
  }

  return (
    <div className="flex min-h-screen flex-col bg-slate-900 text-slate-300 [color-scheme:dark]">
      <header className="border-b border-slate-800 px-8 py-5">
        <h1 className="text-2xl font-bold text-cyan-400">OmniSync: Next-Gen SOC Dashboard</h1>
      </header>
      <main className="flex flex-1 flex-col p-8">{renderContent()}</main>
    </div>
  )
}

export default App
