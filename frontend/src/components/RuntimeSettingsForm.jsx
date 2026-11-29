import { useOllamaModel } from '../hooks/useOllamaModel.js'
import { isValidGeminiApiKey } from '../utils/geminiApiKey.js'
import GeminiApiKeyPanel from './GeminiApiKeyPanel.jsx'
import OllamaModelPanel from './OllamaModelPanel.jsx'

const RADIO_CARD_BASE =
  'cursor-pointer rounded-md border transition-colors duration-200 focus-within:ring-2 focus-within:ring-cyan-400/60'
const RADIO_CARD_IDLE = 'border-slate-700 bg-slate-900/40 text-slate-400 hover:border-slate-500 hover:text-slate-200'
const RADIO_CARD_SELECTED = 'border-cyan-500/70 bg-cyan-500/10 text-cyan-200'

function formatSavedAt(isoTimestamp) {
  if (!isoTimestamp) return null
  const savedAt = new Date(isoTimestamp)
  return Number.isNaN(savedAt.getTime()) ? null : savedAt.toLocaleString('ko-KR', { hour12: false })
}

function SettingField({ title, description, children }) {
  return (
    <fieldset className="grid gap-3 px-5 py-5 lg:grid-cols-[16rem_minmax(0,1fr)] lg:gap-6">
      <div>
        <legend className="text-sm font-medium text-slate-200">{title}</legend>
        <p className="mt-1 text-xs leading-relaxed text-slate-500">{description}</p>
      </div>
      {children}
    </fieldset>
  )
}

function AppliedChip() {
  return (
    <span className="rounded bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-emerald-300 ring-1 ring-inset ring-emerald-500/30">
      적용 중
    </span>
  )
}

function ThresholdSelector({ options, value, appliedValue, onChange, disabled }) {
  return (
    <div className="flex flex-wrap gap-2">
      {options.map((threshold) => {
        const isSelected = threshold === value
        return (
          <label
            key={threshold}
            className={`${RADIO_CARD_BASE} flex min-w-24 flex-col items-center gap-1 px-4 py-3 ${isSelected ? RADIO_CARD_SELECTED : RADIO_CARD_IDLE}`}
          >
            <input
              type="radio"
              name="alert-threshold"
              value={threshold}
              checked={isSelected}
              disabled={disabled}
              onChange={() => onChange(threshold)}
              className="sr-only"
            />
            <span className="font-mono text-lg font-semibold">{threshold}회</span>
            <span className="text-[11px] text-slate-500">이상 시 알람</span>
            {threshold === appliedValue && <AppliedChip />}
          </label>
        )
      })}
    </div>
  )
}

const PROVIDER_TRAITS = {
  gemini: { badge: '민감 정보 마스킹 후 전송', badgeTone: 'bg-emerald-500/10 text-emerald-300 ring-emerald-500/30' },
  ollama: { badge: '외부 전송 없음', badgeTone: 'bg-cyan-500/10 text-cyan-300 ring-cyan-500/30' },
  hybrid: { badge: '마스킹 추론 + 로컬 융합 · 원본 외부 전송 없음', badgeTone: 'bg-violet-500/10 text-violet-300 ring-violet-500/30' },
}
const LOCAL_ENGINE_IDS = ['ollama', 'hybrid']
const FALLBACK_PROVIDER_TRAITS = { badge: null, badgeTone: '' }

function ProviderSelector({ options, localLlm, value, appliedValue, onChange, disabled }) {
  return (
    <div className="grid gap-2 lg:grid-cols-2">
      {options.map((provider) => {
        const isSelected = provider.id === value
        const traits = PROVIDER_TRAITS[provider.id] ?? FALLBACK_PROVIDER_TRAITS
        return (
          <label
            key={provider.id}
            className={`${RADIO_CARD_BASE} flex items-start gap-3 px-4 py-3 lg:last:odd:col-span-2 ${isSelected ? RADIO_CARD_SELECTED : RADIO_CARD_IDLE}`}
          >
            <input
              type="radio"
              name="ai-provider"
              value={provider.id}
              checked={isSelected}
              disabled={disabled}
              onChange={() => onChange(provider.id)}
              className="sr-only"
            />
            <span
              aria-hidden="true"
              className={`mt-1 flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border ${
                isSelected ? 'border-cyan-400' : 'border-slate-600'
              }`}
            >
              {isSelected && <span className="h-1.5 w-1.5 rounded-full bg-cyan-400" />}
            </span>
            <span className="min-w-0 flex-1 space-y-1.5">
              <span className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-semibold">{provider.label}</span>
                {provider.id === appliedValue && <AppliedChip />}
              </span>
              {traits.badge && (
                <span className={`inline-block rounded px-1.5 py-0.5 text-[10px] font-semibold ring-1 ring-inset ${traits.badgeTone}`}>
                  {traits.badge}
                </span>
              )}
              <span className="block text-xs leading-relaxed text-slate-500">{provider.description}</span>
              {LOCAL_ENGINE_IDS.includes(provider.id) && localLlm && (
                <span className="block break-all font-mono text-[11px] text-slate-400">
                  {localLlm.base_url}
                </span>
              )}
            </span>
          </label>
        )
      })}
    </div>
  )
}

function ModelSelector({ options, value, appliedValue, onChange, disabled }) {
  return (
    <div className={`grid gap-2 sm:grid-cols-2 ${disabled ? 'opacity-50' : ''}`}>
      {options.map((model) => {
        const isSelected = model.id === value
        return (
          <label
            key={model.id}
            className={`${RADIO_CARD_BASE} flex items-start gap-3 px-4 py-3 ${isSelected ? RADIO_CARD_SELECTED : RADIO_CARD_IDLE}`}
          >
            <input
              type="radio"
              name="ai-model"
              value={model.id}
              checked={isSelected}
              disabled={disabled}
              onChange={() => onChange(model.id)}
              className="sr-only"
            />
            <span
              aria-hidden="true"
              className={`mt-1 flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border ${
                isSelected ? 'border-cyan-400' : 'border-slate-600'
              }`}
            >
              {isSelected && <span className="h-1.5 w-1.5 rounded-full bg-cyan-400" />}
            </span>
            <span className="min-w-0 flex-1">
              <span className="flex flex-wrap items-center gap-2">
                <span className="break-all font-mono text-sm font-semibold">{model.id}</span>
                {model.id === appliedValue && <AppliedChip />}
              </span>
              <span className="mt-0.5 block text-xs text-slate-500">{model.description}</span>
            </span>
          </label>
        )
      })}
    </div>
  )
}

function Spinner() {
  return <span aria-hidden="true" className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-slate-900/30 border-t-slate-900" />
}

function SaveBar({ isDirty, canSave, isSaving, saveError, updatedAt, onReset }) {
  const savedAtLabel = formatSavedAt(updatedAt)
  const statusText = isDirty
    ? '저장되지 않은 변경 사항이 있습니다.'
    : savedAtLabel
      ? `마지막 저장 · ${savedAtLabel}`
      : '기본값 사용 중 · 아직 저장된 설정이 없습니다.'

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-700 bg-slate-900/40 px-5 py-3">
      <div className="min-w-0" aria-live="polite">
        <p className={`flex items-center gap-2 text-xs ${isDirty ? 'text-amber-300' : 'text-slate-500'}`}>
          <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${isDirty ? 'bg-amber-400' : 'bg-slate-600'}`} />
          {statusText}
        </p>
        {saveError && <p className="mt-1 text-xs text-rose-400">저장 실패: {saveError}</p>}
      </div>
      <div className="flex gap-2">
        <button
          type="button"
          onClick={onReset}
          disabled={!isDirty || isSaving}
          className="rounded-md px-3 py-1.5 text-xs font-medium text-slate-400 ring-1 ring-inset ring-slate-700 transition-colors duration-200 hover:text-slate-200 hover:ring-slate-500 disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:text-slate-400 disabled:hover:ring-slate-700"
        >
          되돌리기
        </button>
        <button
          type="submit"
          disabled={!isDirty || !canSave || isSaving}
          className="flex items-center gap-2 rounded-md bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-slate-900 shadow-lg shadow-cyan-500/20 transition-colors duration-200 hover:bg-cyan-400 disabled:cursor-not-allowed disabled:bg-slate-700 disabled:text-slate-400 disabled:shadow-none"
        >
          {isSaving && <Spinner />}
          {isSaving ? '저장 중...' : '설정 저장 (Save Changes)'}
        </button>
      </div>
    </div>
  )
}

function RuntimeSettingsForm({ settings }) {
  const { remote, draft, saveState, isDirty, updateDraft, resetDraft, save } = settings
  const isHybridEngine = draft.aiProvider === 'hybrid'
  const usesGemini = draft.aiProvider === 'gemini' || isHybridEngine
  const usesOllama = draft.aiProvider === 'ollama' || isHybridEngine
  const ollama = useOllamaModel({ model: draft.ollamaModel, enabled: usesOllama })
  const canSave = (!usesOllama || ollama.isValid) && isValidGeminiApiKey(draft.geminiApiKey)
  const handleSubmit = (event) => {
    event.preventDefault()
    save()
  }

  return (
    <form onSubmit={handleSubmit} className="divide-y divide-slate-700/60">
      <SettingField
        title="버스트 탐지 임계치 (Alert Threshold)"
        description="동일 Source IP에서 blocked/dropped 이벤트가 이 횟수 이상 모이면 중요 알람을 등록합니다. 낮출수록 민감하게 탐지합니다."
      >
        <ThresholdSelector
          options={remote.options.thresholds}
          value={draft.alertThreshold}
          appliedValue={remote.saved.alertThreshold}
          onChange={(alertThreshold) => updateDraft({ alertThreshold })}
          disabled={saveState.isSaving}
        />
      </SettingField>
      <SettingField
        title="AI 분석 엔진 (AI Engine)"
        description="위협 분석을 수행할 엔진입니다. 클라우드 엔진은 사설 IP·이메일·사내 도메인을 가명 토큰으로 바꾼 데이터만 외부로 보내고, 로컬 엔진은 폐쇄망 안에서 원본 그대로 처리합니다. 하이브리드는 마스킹한 데이터로 Gemini가 초안을 만들고 원본과 초안을 로컬 Ollama가 융합하며, 두 엔진을 차례로 호출하므로 시간이 더 걸립니다. 저장 후 다음 분석부터 적용됩니다."
      >
        <ProviderSelector
          options={remote.options.providers}
          localLlm={remote.options.localLlm}
          value={draft.aiProvider}
          appliedValue={remote.saved.aiProvider}
          onChange={(aiProvider) => updateDraft({ aiProvider })}
          disabled={saveState.isSaving}
        />
      </SettingField>
      {usesGemini && (
        <SettingField
          title="Gemini API Key"
          description={`클라우드 엔진이 사용할 Google Gemini API 키입니다. 여기서 저장한 키는 backend/.env의 GEMINI_API_KEY보다 우선하며, 서버를 재시작하지 않고 다음 분석부터 적용됩니다.${
            isHybridEngine ? ' 하이브리드에서 키가 없거나 Gemini 호출이 실패하면 Ollama 단독 분석으로 자동 전환됩니다.' : ''
          }`}
        >
          <GeminiApiKeyPanel
            value={draft.geminiApiKey ?? ''}
            isMarkedForRemoval={Boolean(draft.clearGeminiApiKey)}
            keyStatus={remote.geminiKey}
            onChange={updateDraft}
            disabled={saveState.isSaving}
          />
        </SettingField>
      )}
      {usesOllama && (
        <SettingField
          title="로컬 모델 (Ollama Model)"
          description="로컬 엔진이 사용할 Ollama 모델 이름입니다. 로컬에 없는 모델이면 아래에서 바로 내려받을 수 있습니다. 저장 후 다음 분석부터 적용됩니다."
        >
          <OllamaModelPanel
            value={draft.ollamaModel ?? ''}
            onChange={(ollamaModel) => updateDraft({ ollamaModel })}
            disabled={saveState.isSaving}
            ollama={ollama}
          />
        </SettingField>
      )}
      <SettingField
        title="AI 분석 모델 (AI Model)"
        description={
          usesGemini
            ? '새로 분석하는 위협 로그에 사용할 Gemini 모델입니다. 이미 분석해 캐시에 저장된 공격은 모델을 바꿔도 저장된 결과가 그대로 나오고, 카드에는 생성한 모델이 표시됩니다.'
            : 'Gemini 모델은 클라우드 엔진을 선택했을 때만 사용합니다. 로컬 엔진의 모델은 위의 "로컬 모델" 항목에서 지정합니다.'
        }
      >
        <ModelSelector
          options={remote.options.models}
          value={draft.aiModel}
          appliedValue={remote.saved.aiModel}
          onChange={(aiModel) => updateDraft({ aiModel })}
          disabled={saveState.isSaving || !usesGemini}
        />
      </SettingField>
      <SaveBar
        isDirty={isDirty}
        canSave={canSave}
        isSaving={saveState.isSaving}
        saveError={saveState.error}
        updatedAt={remote.updatedAt}
        onReset={resetDraft}
      />
    </form>
  )
}

export default RuntimeSettingsForm
