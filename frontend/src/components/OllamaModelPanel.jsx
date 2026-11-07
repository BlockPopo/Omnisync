import { useId } from 'react'

const INSTALLED_MODELS_PREVIEW_LIMIT = 6

function InlineSpinner({ className = 'border-cyan-400/30 border-t-cyan-300' }) {
  return <span aria-hidden="true" className={`h-3.5 w-3.5 shrink-0 animate-spin rounded-full border-2 ${className}`} />
}

function ActionButton({ onClick, children, tone = 'primary' }) {
  const tones = {
    primary: 'bg-cyan-500 text-slate-900 shadow-lg shadow-cyan-500/20 hover:bg-cyan-400',
    secondary: 'text-slate-300 ring-1 ring-inset ring-slate-600 hover:text-slate-100 hover:ring-slate-400',
  }
  return (
    <button
      type="button"
      onClick={onClick}
      className={`shrink-0 rounded-md px-3 py-1.5 text-xs font-semibold transition-colors duration-200 ${tones[tone]}`}
    >
      {children}
    </button>
  )
}

function ProgressBar({ percent }) {
  const isIndeterminate = percent === null
  return (
    <div
      role="progressbar"
      aria-label="모델 다운로드 진행률"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={isIndeterminate ? undefined : percent}
      className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800"
    >
      <div
        className={`h-full rounded-full bg-cyan-400 transition-[width] duration-500 ${isIndeterminate ? 'w-1/3 animate-pulse' : ''}`}
        style={isIndeterminate ? undefined : { width: `${percent}%` }}
      />
    </div>
  )
}

function ErrorNotice({ children, action }) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-rose-500/40 bg-rose-950/30 px-3 py-2.5"
    >
      <p className="min-w-0 break-words text-xs leading-relaxed text-rose-400">{children}</p>
      {action}
    </div>
  )
}

function ModelStatus({ status, onPull, onRecheck }) {
  switch (status.kind) {
    case 'checking':
      return (
        <p className="flex items-center gap-2 text-xs text-slate-400">
          <InlineSpinner />
          모델 상태를 확인하는 중...
        </p>
      )
    case 'installed':
      return <p className="text-xs font-medium text-emerald-300">✓ 설치되어 있습니다. 바로 사용할 수 있습니다.</p>
    case 'missing':
      return (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-amber-500/40 bg-amber-950/20 px-3 py-2.5">
          <p className="min-w-0 text-xs leading-relaxed text-amber-300">이 모델이 로컬에 없습니다. 내려받은 뒤 사용할 수 있습니다.</p>
          <ActionButton onClick={onPull}>모델 다운로드</ActionButton>
        </div>
      )
    case 'pulling':
      return (
        <div className="space-y-2 rounded-md border border-cyan-500/30 bg-cyan-950/20 px-3 py-2.5" aria-live="polite">
          <p className="flex items-center gap-2 text-xs text-cyan-200">
            <InlineSpinner />
            <span className="min-w-0 break-all">
              모델 다운로드 중 · {status.phase}
              {status.percent !== null && <span className="ml-1.5 font-mono font-semibold">{status.percent}%</span>}
            </span>
          </p>
          <ProgressBar percent={status.percent} />
          <p className="text-[11px] text-slate-500">모델 크기에 따라 수 분이 걸릴 수 있습니다. 이 화면을 벗어나도 서버에서 계속 내려받습니다.</p>
        </div>
      )
    case 'pullFailed':
      return (
        <ErrorNotice action={<ActionButton onClick={onPull}>다시 다운로드</ActionButton>}>
          모델 다운로드 실패: {status.message}
        </ErrorNotice>
      )
    case 'unreachable':
      return (
        <ErrorNotice action={<ActionButton tone="secondary" onClick={onRecheck}>다시 확인</ActionButton>}>
          {status.message}
        </ErrorNotice>
      )
    case 'invalid':
      return (
        <p role="alert" className="text-xs text-rose-400">
          모델 이름 형식이 올바르지 않습니다. 예: llama3.1, qwen2.5:7b
        </p>
      )
    case 'error':
      return (
        <ErrorNotice action={<ActionButton tone="secondary" onClick={onRecheck}>다시 확인</ActionButton>}>
          모델 상태를 확인하지 못했습니다: {status.message}
        </ErrorNotice>
      )
    default:
      return null
  }
}

function InstalledModelsHint({ models, onPick }) {
  if (models.length === 0) return null
  const visibleModels = models.slice(0, INSTALLED_MODELS_PREVIEW_LIMIT)
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500">
      <span>설치된 모델</span>
      {visibleModels.map((name) => (
        <button
          key={name}
          type="button"
          onClick={() => onPick(name)}
          className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-slate-300 transition-colors duration-200 hover:bg-slate-700 hover:text-slate-100"
        >
          {name}
        </button>
      ))}
      {models.length > visibleModels.length && <span>외 {models.length - visibleModels.length}개</span>}
    </div>
  )
}

/** Model name input + "is it installed?" check; offers a download button (with progress) when the model is missing. */
function OllamaModelPanel({ value, onChange, disabled, ollama }) {
  const { status, installedModels, recheck, startPull } = ollama
  const listId = useId()

  return (
    <div className="space-y-3">
      <div>
        <input
          type="text"
          value={value}
          onChange={(event) => onChange(event.target.value)}
          disabled={disabled}
          list={listId}
          maxLength={100}
          spellCheck={false}
          autoComplete="off"
          aria-label="Ollama 모델 이름"
          placeholder="예: llama3.1"
          className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/70 focus:outline-none focus:ring-2 focus:ring-cyan-400/40 disabled:cursor-not-allowed disabled:opacity-50"
        />
        <datalist id={listId}>
          {installedModels.map((name) => (
            <option key={name} value={name} />
          ))}
        </datalist>
      </div>
      <ModelStatus status={status} onPull={startPull} onRecheck={recheck} />
      <InstalledModelsHint models={installedModels} onPick={onChange} />
    </div>
  )
}

export default OllamaModelPanel
