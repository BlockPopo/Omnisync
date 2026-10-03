import { useEffect } from 'react'

// Must match the `toast-timer` animation duration in tailwind.config.js.
const TOAST_DURATION_MS = 3000

function Toast({ toast, onDismiss }) {
  useEffect(() => {
    const timer = setTimeout(() => onDismiss(toast.id), TOAST_DURATION_MS)
    return () => clearTimeout(timer)
  }, [toast.id, onDismiss])

  return (
    <div
      role="status"
      className="pointer-events-auto relative w-80 animate-toast-in overflow-hidden rounded-md border border-l-[3px] border-slate-700 border-l-rose-500 bg-slate-900/95 shadow-xl shadow-black/40 backdrop-blur"
    >
      <div className="flex items-start gap-3 px-4 py-3">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="mt-0.5 h-4 w-4 shrink-0 text-rose-400">
          <path strokeLinejoin="round" d="M12 3L2 21h20L12 3z" />
          <path strokeLinecap="round" d="M12 10v5M12 18h.01" />
        </svg>
        <div className="min-w-0 flex-1">
          <p className="text-sm text-slate-200">
            경고: <span className="font-mono font-semibold text-rose-300">{toast.ip}</span>에서 비정상적인 접근 시도 폭증
          </p>
          <p className="mt-0.5 text-xs text-slate-500">차단 {toast.count}건 탐지 · Critical Alerts에 등록됨</p>
        </div>
        <button
          type="button"
          onClick={() => onDismiss(toast.id)}
          aria-label="알림 닫기"
          className="text-slate-500 transition-colors hover:text-slate-300"
        >
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="h-4 w-4">
            <path strokeLinecap="round" d="M6 6l12 12M18 6L6 18" />
          </svg>
        </button>
      </div>
      <span className="absolute inset-x-0 bottom-0 h-0.5 origin-left animate-toast-timer bg-rose-500/60" />
    </div>
  )
}

function ToastStack({ toasts, onDismiss }) {
  return (
    <div aria-live="polite" className="pointer-events-none fixed bottom-6 right-6 z-40 flex flex-col gap-2">
      {toasts.map((toast) => (
        <Toast key={toast.id} toast={toast} onDismiss={onDismiss} />
      ))}
    </div>
  )
}

export default ToastStack
