import { API_BASE_URL } from '../api/omnisyncApi.js'
import PageHeader from '../components/PageHeader.jsx'
import { usePageTitle } from '../hooks/usePageTitle.js'
import { POLL_INTERVAL_MS, useSocData } from '../hooks/useSocMonitor.js'
import { MAX_TRACKED_ALERTS } from '../utils/threatDetection.js'

function SettingRow({ label, value, source }) {
  return (
    <div className="grid gap-1 px-5 py-4 sm:grid-cols-[16rem_minmax(0,1fr)_auto] sm:items-center">
      <dt className="text-sm text-slate-300">{label}</dt>
      <dd className="break-all font-mono text-sm text-cyan-300">{value}</dd>
      <dd className="text-xs text-slate-500">{source}</dd>
    </div>
  )
}

function Settings() {
  usePageTitle('Settings')
  const { burstThreshold, metrics } = useSocData()
  const windowLineLimit = metrics?.window_line_limit

  const settings = [
    { label: 'API Endpoint', value: API_BASE_URL, source: 'VITE_API_BASE_URL' },
    { label: '로그 폴링 주기', value: `${POLL_INTERVAL_MS / 1000}초`, source: '프론트엔드 상수' },
    {
      label: '실시간 수집 윈도우',
      value: Number.isFinite(windowLineLimit) ? `최근 ${windowLineLimit.toLocaleString('en-US')}줄` : '서버 응답 대기 중',
      source: '백엔드 API (window_line_limit)',
    },
    { label: '버스트 탐지 임계치', value: `blocked/dropped ${burstThreshold}건 이상`, source: '백엔드 API (alert_threshold)' },
    { label: '추적 알람 최대 개수', value: `${MAX_TRACKED_ALERTS}건`, source: '프론트엔드 상수' },
    { label: 'CORS 허용 Origin', value: '서버 환경변수로 관리', source: 'OMNISYNC_ALLOWED_ORIGINS' },
  ]

  return (
    <div className="flex min-w-0 flex-col gap-6">
      <PageHeader title="Settings" description="현재 적용 중인 런타임 구성입니다. 값은 환경변수와 서버 설정에서 관리되며 이 화면은 읽기 전용입니다." />
      <section aria-labelledby="runtime-config-title" className="rounded-lg border border-slate-700 bg-slate-800/50">
        <h3 id="runtime-config-title" className="border-b border-slate-700 px-5 py-3 text-sm font-semibold text-slate-200">
          Runtime Configuration
        </h3>
        <dl className="divide-y divide-slate-700/60">
          {settings.map((setting) => (
            <SettingRow key={setting.label} {...setting} />
          ))}
        </dl>
      </section>
    </div>
  )
}

export default Settings
