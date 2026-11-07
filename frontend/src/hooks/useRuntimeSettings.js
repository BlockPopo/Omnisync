import { useCallback, useEffect, useState } from 'react'
import { fetchRuntimeSettings, putRuntimeSettings } from '../api/omnisyncApi.js'

function toClientSettings(payload) {
  const settings = payload?.settings ?? {}
  const options = payload?.options ?? {}
  return {
    saved: {
      alertThreshold: settings.alert_threshold,
      aiModel: settings.ai_model,
      aiProvider: settings.ai_provider,
      ollamaModel: settings.ollama_model,
    },
    options: {
      thresholds: Array.isArray(options.alert_thresholds) ? options.alert_thresholds : [],
      models: Array.isArray(options.ai_models) ? options.ai_models : [],
      providers: Array.isArray(options.ai_providers) ? options.ai_providers : [],
      localLlm: options.local_llm ?? null,
    },
    updatedAt: payload?.updated_at ?? null,
  }
}

function isSameSettings(a, b) {
  return (
    a?.alertThreshold === b?.alertThreshold &&
    a?.aiModel === b?.aiModel &&
    a?.aiProvider === b?.aiProvider &&
    a?.ollamaModel?.trim() === b?.ollamaModel?.trim()
  )
}

/** Loads server-owned runtime settings, tracks an editable draft, and saves it back. */
export function useRuntimeSettings({ onSaved } = {}) {
  const [remote, setRemote] = useState(null)
  const [draft, setDraft] = useState(null)
  const [loadState, setLoadState] = useState({ status: 'loading', error: null })
  const [saveState, setSaveState] = useState({ isSaving: false, error: null })
  const [reloadToken, setReloadToken] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    fetchRuntimeSettings(controller.signal)
      .then((payload) => {
        const next = toClientSettings(payload)
        setRemote(next)
        setDraft(next.saved)
        setLoadState({ status: 'ready', error: null })
      })
      .catch((error) => {
        if (error.name !== 'AbortError') setLoadState({ status: 'error', error: error.message })
      })
    return () => controller.abort()
  }, [reloadToken])

  const reload = useCallback(() => {
    setLoadState({ status: 'loading', error: null })
    setReloadToken((token) => token + 1)
  }, [])

  const updateDraft = useCallback((patch) => {
    setDraft((current) => ({ ...current, ...patch }))
    setSaveState((current) => (current.error ? { ...current, error: null } : current))
  }, [])

  const resetDraft = useCallback(() => {
    setDraft(remote?.saved ?? null)
    setSaveState({ isSaving: false, error: null })
  }, [remote])

  const isDirty = Boolean(remote && draft && !isSameSettings(remote.saved, draft))

  const save = useCallback(async () => {
    if (!draft || saveState.isSaving) return
    setSaveState({ isSaving: true, error: null })
    try {
      const next = toClientSettings(await putRuntimeSettings(draft))
      setRemote(next)
      setDraft(next.saved)
      setSaveState({ isSaving: false, error: null })
      onSaved?.(next.saved)
    } catch (error) {
      setSaveState({ isSaving: false, error: error.message })
    }
  }, [draft, onSaved, saveState.isSaving])

  return { remote, draft, loadState, saveState, isDirty, updateDraft, resetDraft, save, reload }
}
