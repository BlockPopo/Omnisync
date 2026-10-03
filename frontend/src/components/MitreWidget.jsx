import { memo, useMemo } from 'react'

const KILL_CHAIN_TACTICS = [
  { id: 'TA0043', name: 'Reconnaissance' },
  { id: 'TA0001', name: 'Initial Access' },
  { id: 'TA0002', name: 'Execution' },
  { id: 'TA0006', name: 'Credential Access' },
  { id: 'TA0011', name: 'Command and Control' },
]

const TACTIC_IDS_BY_VENDOR = {
  'MS-Exchange': ['TA0043', 'TA0001'],
  Apache: ['TA0002'],
  FortiGate: ['TA0011'],
}

function countEventsByTactic(logs) {
  const eventCounts = new Map()
  for (const log of logs) {
    for (const tacticId of TACTIC_IDS_BY_VENDOR[log.Vendor] ?? []) {
      eventCounts.set(tacticId, (eventCounts.get(tacticId) ?? 0) + 1)
    }
  }
  return eventCounts
}

function KillChainArrow() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true" className="h-5 w-5 shrink-0 text-slate-600">
      <path strokeLinecap="round" strokeLinejoin="round" d="M4 12h15m-5-5 5 5-5 5" />
    </svg>
  )
}

const TacticBlock = memo(function TacticBlock({ tactic, eventCount }) {
  const isActive = eventCount > 0
  const stateStyle = isActive
    ? 'border-rose-500 bg-rose-500/10 text-rose-400 shadow-lg shadow-rose-500/10 hover:bg-rose-500/15'
    : 'border-slate-700 text-slate-500 shadow-none hover:border-slate-600'

  return (
    <div
      className={`flex min-w-28 flex-1 flex-col gap-1 self-stretch rounded-lg border px-3 py-3 transition-all duration-300 ease-out ${stateStyle}`}
    >
      <span className="font-mono text-[11px] opacity-70">{tactic.id}</span>
      <span className="text-sm font-semibold">{tactic.name}</span>
      <span className="text-xs opacity-80">{isActive ? `${eventCount} event(s) detected` : 'No activity'}</span>
    </div>
  )
})

function MitreWidget({ logs }) {
  const eventCountsByTactic = useMemo(() => countEventsByTactic(logs), [logs])

  return (
    <section className="min-w-0 rounded-lg border border-slate-700 bg-slate-800/50 p-4 sm:p-5">
      <header className="mb-4 flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
          MITRE ATT&amp;CK Tactics Overview
        </h2>
        <span className="whitespace-nowrap text-xs text-slate-500">
          {eventCountsByTactic.size} / {KILL_CHAIN_TACTICS.length} tactics active
        </span>
      </header>
      <ol className="flex items-stretch gap-2 overflow-x-auto pb-1">
        {KILL_CHAIN_TACTICS.map((tactic, index) => (
          <li key={tactic.id} className="flex flex-1 items-center gap-2">
            {index > 0 && <KillChainArrow />}
            <TacticBlock tactic={tactic} eventCount={eventCountsByTactic.get(tactic.id) ?? 0} />
          </li>
        ))}
      </ol>
    </section>
  )
}

export default memo(MitreWidget)
