import { useCallback } from 'react'
import { API_BASE_URL } from '../api/omnisyncApi.js'
import PageHeader from '../components/PageHeader.jsx'
import RuntimeSettingsForm from '../components/RuntimeSettingsForm.jsx'
import { usePageTitle } from '../hooks/usePageTitle.js'
import { useRuntimeSettings } from '../hooks/useRuntimeSettings.js'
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

function SettingsPanel({ titleId, title, badge, children }) {
  return (
    <section aria-labelledby={titleId} className="overflow-hidden rounded-lg border border-slate-700 bg-slate-800/50">
      <div className="flex items-center justify-between gap-3 border-b border-slate-700 px-5 py-3">
        <h3 id={titleId} className="text-sm font-semibold text-slate-200">
          {title}
        </h3>
        {badge && <span className="font-mono text-[11px] text-slate-500">{badge}</span>}
      </div>
      {children}
    </section>
  )
}

function SettingsFormSkeleton() {
  return (
    <div role="status" aria-label="설정을 불러오는 중" className="flex flex-col gap-4 px-5 py-6">
      {[0, 1].map((row) => (
        <div key={row} className="grid animate-pulse gap-3 lg:grid-cols-[16rem_minmax(0,1fr)]">
          <div className="h-10 rounded bg-slate-700/50" />
          <div className="h-16 rounded bg-slate-700/40" />
        </div>
      ))}
    </div>
  )
}

function SettingsLoadError({ message, onRetry }) {
  return (
    <div role="alert" className="flex flex-wrap items-center justify-between gap-3 px-5 py-6">
      <p className="text-sm text-rose-400">설정을 불러오지 못했습니다: {message}</p>
      <button
        type="button"
        onClick={onRetry}
        className="rounded-md px-3 py-1.5 text-xs font-medium text-slate-300 ring-1 ring-inset ring-slate-600 transition-colors duration-200 hover:text-white hover:ring-slate-400"
      >
        다시 시도
      </button>
    </div>
  )
}

function describeSavedEngine(saved) {
  if (saved.aiProvider === 'ollama') return `로컬 Ollama ${saved.ollamaModel}`
  if (saved.aiProvider === 'hybrid') return `하이브리드 Gemini ${saved.aiModel} (마스킹) + Ollama ${saved.ollamaModel}`
  return `Gemini ${saved.aiModel} (마스킹)`
}

function Settings() {
  usePageTitle('Settings')
  const { metrics, notify } = useSocData()
  const windowLineLimit = metrics?.window_line_limit

  const announceSaved = useCallback(
    (saved, { apiKeyChanged = false } = {}) => {
      const engine = describeSavedEngine(saved)
      const keyNote = apiKeyChanged ? ' · API 키 갱신됨' : ''
      notify({ variant: 'settingsSaved', summary: `임계치 ${saved.alertThreshold}회 · AI 엔진 ${engine}${keyNote}` })
    },
    [notify],
  )
  const runtimeSettings = useRuntimeSettings({ onSaved: announceSaved })
  const { loadState, remote, draft, reload } = runtimeSettings

  const readOnlySettings = [
    { label: 'API Endpoint', value: API_BASE_URL, source: 'VITE_API_BASE_URL' },
    { label: '로그 폴링 주기', value: `${POLL_INTERVAL_MS / 1000}초`, source: '프론트엔드 상수' },
    {
      label: '실시간 수집 윈도우',
      value: Number.isFinite(windowLineLimit) ? `최근 ${windowLineLimit.toLocaleString('en-US')}줄` : '서버 응답 대기 중',
      source: '백엔드 API (window_line_limit)',
    },
    { label: '추적 알람 최대 개수', value: `${MAX_TRACKED_ALERTS}건`, source: '프론트엔드 상수' },
    { label: 'CORS 허용 Origin', value: '서버 환경변수로 관리', source: 'OMNISYNC_ALLOWED_ORIGINS' },
  ]

  return (
    <div className="flex min-w-0 flex-col gap-6">
      <PageHeader
        title="Settings"
        description="탐지·AI 설정은 저장 즉시 서버에 반영되고, 서버 재시작이나 새로고침 후에도 유지됩니다."
      />
      <SettingsPanel titleId="detection-settings-title" title="Detection & AI" badge="backend/runtime_config.json">
        {loadState.status === 'loading' && <SettingsFormSkeleton />}
        {loadState.status === 'error' && <SettingsLoadError message={loadState.error} onRetry={reload} />}
        {loadState.status === 'ready' && remote && draft && <RuntimeSettingsForm settings={runtimeSettings} />}
      </SettingsPanel>
      <SettingsPanel titleId="runtime-config-title" title="Runtime Configuration" badge="읽기 전용">
        <dl className="divide-y divide-slate-700/60">
          {readOnlySettings.map((setting) => (
            <SettingRow key={setting.label} {...setting} />
          ))}
        </dl>
      </SettingsPanel>
    </div>
  )
}

export default Settings
