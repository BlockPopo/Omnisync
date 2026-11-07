import { useCallback, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import LiveDataGate from '../components/LiveDataGate.jsx'
import LogFilterBar from '../components/LogFilterBar.jsx'
import LogTable from '../components/LogTable.jsx'
import PageHeader from '../components/PageHeader.jsx'
import PayloadModal from '../components/PayloadModal.jsx'
import TimelineReplay from '../components/TimelineReplay.jsx'
import { usePageTitle } from '../hooks/usePageTitle.js'
import { useReplay } from '../hooks/useReplay.js'
import { useSocData } from '../hooks/useSocMonitor.js'
import { ALL_VENDORS, filterLogs, isFilterActive } from '../utils/logFilters.js'

const VENDOR_PARAM = 'vendor'
const IP_PARAM = 'ip'

function useLogFilters() {
  const [searchParams, setSearchParams] = useSearchParams()
  const vendor = searchParams.get(VENDOR_PARAM) ?? ALL_VENDORS
  const ipQuery = searchParams.get(IP_PARAM) ?? ''

  const updateParam = useCallback(
    (key, value, emptyValue) => {
      setSearchParams(
        (currentParams) => {
          const nextParams = new URLSearchParams(currentParams)
          if (value === emptyValue) nextParams.delete(key)
          else nextParams.set(key, value)
          return nextParams
        },
        { replace: true },
      )
    },
    [setSearchParams],
  )

  const setVendor = useCallback((value) => updateParam(VENDOR_PARAM, value, ALL_VENDORS), [updateParam])
  const setIpQuery = useCallback((value) => updateParam(IP_PARAM, value, ''), [updateParam])
  const resetFilters = useCallback(() => setSearchParams({}, { replace: true }), [setSearchParams])

  return { vendor, ipQuery, setVendor, setIpQuery, resetFilters }
}

function ThreatLogs() {
  usePageTitle('Threat Logs')
  const { logs, isLoading, error, blockedIps } = useSocData()
  const [selectedLog, setSelectedLog] = useState(null)
  const { vendor, ipQuery, setVendor, setIpQuery, resetFilters } = useLogFilters()
  const replay = useReplay(logs)

  const vendors = useMemo(() => [...new Set(logs.map((log) => log.Vendor).filter(Boolean))].sort(), [logs])
  const visibleLogs = useMemo(
    () => filterLogs(replay.replayedLogs, vendor, ipQuery),
    [replay.replayedLogs, vendor, ipQuery],
  )
  const closePayloadModal = useCallback(() => setSelectedLog(null), [])
  const emptyMessage = isFilterActive(vendor, ipQuery)
    ? '필터 조건에 맞는 이벤트가 없습니다.'
    : '현재 리플레이 시점 이전에 발생한 이벤트가 없습니다.'

  return (
    <div className="flex min-w-0 flex-col gap-6">
      <PageHeader
        title="Threat Logs"
        description="수집 윈도우의 정규화 로그를 벤더·IP로 좁혀 보고, 리플레이로 공격 흐름을 재구성합니다."
      />
      <LiveDataGate isLoading={isLoading} error={error} hasData={logs.length > 0}>
        <LogFilterBar
          vendors={vendors}
          vendor={vendor}
          ipQuery={ipQuery}
          onVendorChange={setVendor}
          onIpQueryChange={setIpQuery}
          onReset={resetFilters}
          matchedCount={visibleLogs.length}
          totalCount={replay.replayedLogs.length}
        />
        <LogTable
          logs={visibleLogs}
          onAnalyze={setSelectedLog}
          emptyMessage={emptyMessage}
          heightClassName="max-h-[calc(100vh-24rem)] min-h-[20rem]"
        />
        {replay.replayTimeRange && (
          <TimelineReplay
            timeRange={replay.replayTimeRange}
            currentTime={replay.effectiveReplayTime}
            isPlaying={replay.isPlaybackActive}
            isLive={replay.isLive}
            onTogglePlay={replay.toggleReplay}
            onSeek={replay.seekReplay}
            onGoLive={replay.goLive}
            replayedCount={replay.replayedLogs.length}
            totalCount={logs.length}
          />
        )}
      </LiveDataGate>
      {selectedLog && (
        <PayloadModal
          key={selectedLog.Event_ID}
          log={selectedLog}
          isIpBlocked={blockedIps.has(selectedLog.Source_IP)}
          onClose={closePayloadModal}
        />
      )}
    </div>
  )
}

export default ThreatLogs
