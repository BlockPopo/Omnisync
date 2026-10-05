import { useMemo } from 'react'
import { Outlet } from 'react-router-dom'
import GlobalNav from './components/GlobalNav.jsx'
import ToastStack from './components/ToastStack.jsx'
import { useSocMonitor } from './hooks/useSocMonitor.js'
import { isActionableAlert } from './utils/threatDetection.js'

function App() {
  const monitor = useSocMonitor()
  const activeAlertCount = useMemo(() => monitor.alerts.filter(isActionableAlert).length, [monitor.alerts])

  return (
    <div className="flex min-h-screen flex-col bg-slate-900 text-slate-300 [color-scheme:dark]">
      <GlobalNav badges={{ activeAlerts: activeAlertCount }} lastSyncedAt={monitor.lastSyncedAt} error={monitor.error} />
      <main className="flex min-w-0 flex-1 flex-col p-4 sm:p-6 lg:p-8">
        <Outlet context={monitor} />
      </main>
      <ToastStack toasts={monitor.toasts} onDismiss={monitor.dismissToast} />
    </div>
  )
}

export default App
