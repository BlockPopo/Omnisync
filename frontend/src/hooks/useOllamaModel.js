import { useCallback, useEffect, useState } from 'react'
import { fetchOllamaStatus, postOllamaPull } from '../api/omnisyncApi.js'

export const OLLAMA_MODEL_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$/
export const OLLAMA_NOT_RUNNING_MESSAGE =
  'Ollama가 실행 중이 아닙니다. 공식 홈페이지(https://ollama.com)에서 설치 후 실행해 주세요.'

const HTTP_SERVICE_UNAVAILABLE = 503
const CHECK_DEBOUNCE_MS = 400
const PULL_POLL_INTERVAL_MS = 1500
const PULL_PREPARING_PHASE = '다운로드 준비 중'

const EMPTY_MODELS = []
const CHECKING = { kind: 'checking' }
const INVALID = { kind: 'invalid' }

/**
 * Status kinds: invalid | checking | installed | missing | pulling | pullFailed | unreachable | error.
 * `unreachable` is Ollama not installed/running (HTTP 503 from the backend).
 */
function statusFromResponse(body) {
  if (body?.model_installed) return { kind: 'installed' }
  const pull = body?.pull
  if (pull?.status === 'pulling') {
    return { kind: 'pulling', phase: pull.phase || PULL_PREPARING_PHASE, percent: pull.percent ?? null }
  }
  if (pull?.status === 'error') return { kind: 'pullFailed', message: pull.error }
  return { kind: 'missing' }
}

function statusFromError(error) {
  if (error.status === HTTP_SERVICE_UNAVAILABLE) {
    return { kind: 'unreachable', message: error.detail || OLLAMA_NOT_RUNNING_MESSAGE }
  }
  return { kind: 'error', message: error.message }
}

export function isValidOllamaModelName(name) {
  return OLLAMA_MODEL_PATTERN.test(name.trim())
}

/** Checks whether `model` exists in the local Ollama, starts a download when it does not, and follows its progress. */
export function useOllamaModel({ model, enabled }) {
  // The last known status is tagged with the model it describes; a status for another name is never shown.
  const [known, setKnown] = useState({ model: null, status: CHECKING })
  const [installedModels, setInstalledModels] = useState(EMPTY_MODELS)
  const [refreshToken, setRefreshToken] = useState(0)
  const modelName = model?.trim() ?? ''
  const isValid = isValidOllamaModelName(modelName)

  const publish = useCallback((forModel, status) => setKnown({ model: forModel, status }), [])

  useEffect(() => {
    if (!enabled || !isValid) return

    const controller = new AbortController()
    let timer

    const check = async () => {
      try {
        const body = await fetchOllamaStatus(modelName, controller.signal)
        setInstalledModels(Array.isArray(body.installed_models) ? body.installed_models : EMPTY_MODELS)
        const next = statusFromResponse(body)
        publish(modelName, next)
        if (next.kind === 'pulling') timer = setTimeout(check, PULL_POLL_INTERVAL_MS)
      } catch (error) {
        if (error.name !== 'AbortError') publish(modelName, statusFromError(error))
      }
    }

    timer = setTimeout(check, CHECK_DEBOUNCE_MS)
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [enabled, isValid, modelName, refreshToken, publish])

  const recheck = useCallback(() => {
    publish(modelName, CHECKING)
    setRefreshToken((token) => token + 1)
  }, [modelName, publish])

  const startPull = useCallback(async () => {
    publish(modelName, { kind: 'pulling', phase: PULL_PREPARING_PHASE, percent: null })
    try {
      await postOllamaPull(modelName)
      setRefreshToken((token) => token + 1)
    } catch (error) {
      publish(modelName, statusFromError(error))
    }
  }, [modelName, publish])

  const status = !isValid ? INVALID : known.model === modelName ? known.status : CHECKING
  return { status, installedModels, isValid, recheck, startPull }
}
