import { useCallback, useEffect, useState } from 'react'
import { fetchResponseHistory } from '../api/omnisyncApi.js'
import CriticalAlertsPanel from '../components/CriticalAlertsPanel.jsx'
import PageHeader from '../components/PageHeader.jsx'
import ResponseHistoryTable from '../components/ResponseHistoryTable.jsx'
import { usePageTitle } from '../hooks/usePageTitle.js'
import { useSocData } from '../hooks/useSocMonitor.js'

function useResponseHistory(revision) {
  const [history, setHistory] = useState([])
  const [isLoading, setIsLoading] = useState(true)
  const [error, setError] = useState(null)

  useEffect(() => {
    const controller = new AbortController()
    fetchResponseHistory(controller.signal)
      .then((records) => {
        setHistory(records)
        setError(null)
      })
      .catch((fetchError) => {
        if (fetchError.name !== 'AbortError') setError(fetchError.message)
      })
      .finally(() => {
        if (!controller.signal.aborted) setIsLoading(false)
      })
    return () => controller.abort()
  }, [revision])

  const markUnblocked = useCallback((ip) => {
    setHistory((current) =>
      current.map((record) => (record.ip === ip && record.status === 'resolved' ? { ...record, status: 'unblocked' } : record)),
    )
  }, [])

  return { history, isLoading, error, markUnblocked }
}

function SoarHistory() {
  usePageTitle('SOAR Playbooks')
  const { alerts, burstThreshold, blockMaliciousIp, unblockMaliciousIp, responseRevision } = useSocData()
  const { history, isLoading, error, markUnblocked } = useResponseHistory(responseRevision)
  const releaseBlock = useCallback(
    async (ip) => {
      const released = await unblockMaliciousIp(ip)
      if (released) markUnblocked(ip)
      return released
    },
    [markUnblocked, unblockMaliciousIp],
  )

  return (
    <div className="flex min-w-0 flex-col gap-6">
      <PageHeader
        title="SOAR Playbooks"
        description="대응 대기 중인 중요 알람을 처리하고, 실행된 차단 플레이북 이력을 감사합니다."
      />
      <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-[22rem_minmax(0,1fr)]">
        <aside className="min-w-0 lg:sticky lg:top-20">
          <CriticalAlertsPanel
            alerts={alerts}
            burstThreshold={burstThreshold}
            onBlockIp={blockMaliciousIp}
            onUnblockIp={releaseBlock}
          />
        </aside>
        <div className="min-w-0">
          <ResponseHistoryTable history={history} isLoading={isLoading} error={error} onUnblockIp={releaseBlock} />
        </div>
      </div>
    </div>
  )
}

export default SoarHistory
