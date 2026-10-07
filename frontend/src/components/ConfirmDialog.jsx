import { useEffect, useRef, useState } from 'react'

const FOCUSABLE_SELECTOR = 'button:not([disabled]), [href], input:not([disabled]), [tabindex]:not([tabindex="-1"])'

function trapTabKey(event, container) {
  const focusable = [...(container?.querySelectorAll(FOCUSABLE_SELECTOR) ?? [])]
  if (focusable.length === 0) {
    event.preventDefault()
    return
  }
  const first = focusable[0]
  const last = focusable.at(-1)
  const isFocusInside = container.contains(document.activeElement)
  if (event.shiftKey && (document.activeElement === first || !isFocusInside)) {
    event.preventDefault()
    last.focus()
  } else if (!event.shiftKey && (document.activeElement === last || !isFocusInside)) {
    event.preventDefault()
    first.focus()
  }
}

function ConfirmDialog({ title, description, confirmLabel, pendingLabel = '처리 중...', onConfirm, onClose }) {
  const dialogRef = useRef(null)
  const cancelRef = useRef(null)
  const [isPending, setIsPending] = useState(false)

  useEffect(() => {
    const previouslyFocused = document.activeElement
    cancelRef.current?.focus()
    return () => {
      if (previouslyFocused?.isConnected) previouslyFocused.focus()
    }
  }, [])

  useEffect(() => {
    const handleKeyDown = (event) => {
      if (isPending) return
      if (event.key === 'Escape') onClose()
      else if (event.key === 'Tab') trapTabKey(event, dialogRef.current)
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [isPending, onClose])

  const submit = async () => {
    setIsPending(true)
    try {
      await onConfirm()
      onClose()
    } finally {
      setIsPending(false)
    }
  }

  return (
    <div
      onClick={(event) => {
        if (!isPending && event.target === event.currentTarget) onClose()
      }}
      className="fixed inset-0 z-50 flex animate-fade-in items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
    >
      <div
        ref={dialogRef}
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="confirm-dialog-title"
        aria-describedby="confirm-dialog-description"
        className="w-full max-w-md animate-modal-in rounded-xl border border-slate-600 bg-slate-900 p-6 shadow-2xl shadow-black/50"
      >
        <h2 id="confirm-dialog-title" className="text-base font-semibold text-slate-100">
          {title}
        </h2>
        <p id="confirm-dialog-description" className="mt-2 text-sm leading-relaxed text-slate-400">
          {description}
        </p>
        <div className="mt-5 flex justify-end gap-2">
          <button
            ref={cancelRef}
            type="button"
            onClick={onClose}
            disabled={isPending}
            className="rounded-md px-3 py-1.5 text-sm text-slate-300 transition-colors duration-200 hover:bg-slate-800 disabled:opacity-50"
          >
            취소
          </button>
          <button
            type="button"
            onClick={submit}
            disabled={isPending}
            className="rounded-md bg-amber-500 px-3 py-1.5 text-sm font-semibold text-slate-950 transition-colors duration-200 hover:bg-amber-400 disabled:opacity-60"
          >
            {isPending ? pendingLabel : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}

export default ConfirmDialog
