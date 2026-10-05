import { lazy, Suspense } from 'react'
import ChartErrorBoundary from '../components/ChartErrorBoundary.jsx'
import CriticalAlertsPanel from '../components/CriticalAlertsPanel.jsx'
import LiveDataGate from '../components/LiveDataGate.jsx'
import MetricsCards from '../components/MetricsCards.jsx'
import MitreWidget from '../components/MitreWidget.jsx'
import PageHeader from '../components/PageHeader.jsx'
import RecentLogsTable from '../components/RecentLogsTable.jsx'
import TrafficChartSkeleton from '../components/TrafficChartSkeleton.jsx'
import { usePageTitle } from '../hooks/usePageTitle.js'
import { useSocData } from '../hooks/useSocMonitor.js'

const TrafficChart = lazy(() => import('../components/TrafficChart.jsx'))

function DashboardOverview() {
  usePageTitle('Dashboard')
  const { logs, metrics, isLoading, error, alerts, burstThreshold, blockMaliciousIp } = useSocData()
  const trafficTrend = Array.isArray(metrics?.traffic_trend) ? metrics.traffic_trend : undefined

  return (
    <div className="flex min-w-0 flex-col gap-6">
      <PageHeader title="Dashboard Overview" description="수집 윈도우 전체의 위협 현황을 한눈에 봅니다." />
      <LiveDataGate isLoading={isLoading} error={error} hasData={logs.length > 0}>
        <MetricsCards
          totalEvents={metrics?.total_events}
          blockedThreats={metrics?.blocked_threats}
          activeAlerts={metrics?.active_alerts}
          windowLineLimit={metrics?.window_line_limit}
        />
        <div className="grid grid-cols-1 items-start gap-6 xl:grid-cols-[minmax(0,1fr)_20rem]">
          <div className="flex min-w-0 flex-col gap-6">
            <ChartErrorBoundary>
              <Suspense fallback={<TrafficChartSkeleton />}>
                <TrafficChart trend={trafficTrend} />
              </Suspense>
            </ChartErrorBoundary>
            <MitreWidget logs={logs} />
            <RecentLogsTable logs={logs} />
          </div>
          <aside className="min-w-0 xl:sticky xl:top-20">
            <CriticalAlertsPanel alerts={alerts} burstThreshold={burstThreshold} onBlockIp={blockMaliciousIp} />
          </aside>
        </div>
      </LiveDataGate>
    </div>
  )
}

export default DashboardOverview
