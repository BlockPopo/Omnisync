export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000'

async function readErrorDetail(response) {
  try {
    const body = await response.json()
    return typeof body?.detail === 'string' ? body.detail : null
  } catch {
    return null
  }
}

const REQUEST_TIMEOUT_MS = 30_000
const TIMEOUT_ERROR_NAME = 'TimeoutError'
export const REQUEST_TIMEOUT_MESSAGE = '서버 응답 시간이 초과되었습니다. 잠시 후 다시 시도하세요.'

/** A hung connection must fail instead of freezing polling or a spinner forever; the caller's own abort still wins. */
function withRequestTimeout(callerSignal) {
  const timeoutSignal = AbortSignal.timeout(REQUEST_TIMEOUT_MS)
  return callerSignal ? AbortSignal.any([callerSignal, timeoutSignal]) : timeoutSignal
}

function toTimeoutError(error) {
  return error?.name === TIMEOUT_ERROR_NAME
    ? Object.assign(new Error(REQUEST_TIMEOUT_MESSAGE), { name: TIMEOUT_ERROR_NAME })
    : error
}

async function requestJson(path, { signal, ...options } = {}) {
  try {
    const response = await fetch(`${API_BASE_URL}${path}`, { ...options, signal: withRequestTimeout(signal) })
    if (!response.ok) {
      const detail = await readErrorDetail(response)
      const error = new Error(detail ? `${detail} (HTTP ${response.status})` : `HTTP ${response.status}`)
      error.status = response.status
      error.detail = detail
      throw error
    }
    return await response.json()
  } catch (error) {
    throw toTimeoutError(error)
  }
}

export function fetchLogs(signal) {
  return requestJson('/api/logs', { signal })
}

export function deleteBlockIp(ip) {
  return requestJson(`/api/soar/block/${encodeURIComponent(ip)}`, { method: 'DELETE' })
}

export function postBlockIp({ ip, peakCount, vendors }) {
  return requestJson('/api/response/block-ip', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip, peak_count: peakCount ?? null, vendors: vendors ?? [] }),
  })
}

/** Cache hit -> `{ status: 'completed', briefing }`; new log -> `{ status: 'pending', payload_hash }` (HTTP 202). */
export function postThreatAnalysis({ log, payload }, signal) {
  return requestJson('/api/analyze-threat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ log, payload }),
    signal,
  })
}

export function fetchThreatAnalysis(payloadHash, signal) {
  return requestJson(`/api/analyze-threat/${encodeURIComponent(payloadHash)}`, { signal })
}

export async function fetchResponseHistory(signal) {
  const payload = await requestJson('/api/response/history', { signal })
  return Array.isArray(payload?.history) ? payload.history : []
}

export function fetchRuntimeSettings(signal) {
  return requestJson('/api/settings', { signal })
}

/** The Gemini key is write-only: it is sent only when newly typed (omitted = keep the stored key) or flagged for removal. */
export function putRuntimeSettings({
  alertThreshold,
  aiModel,
  aiProvider,
  ollamaModel,
  geminiApiKey = '',
  clearGeminiApiKey = false,
}) {
  return requestJson('/api/settings', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      alert_threshold: alertThreshold,
      ai_model: aiModel,
      ai_provider: aiProvider,
      ollama_model: ollamaModel,
      gemini_api_key: geminiApiKey.trim() || undefined,
      clear_gemini_api_key: clearGeminiApiKey,
    }),
  })
}

/** Installed Ollama models plus the state (installed / downloading / failed) of `model`. HTTP 503 = Ollama is not running. */
export function fetchOllamaStatus(model, signal) {
  return requestJson(`/api/ollama/tags?model=${encodeURIComponent(model)}`, { signal })
}

export function postOllamaPull(model) {
  return requestJson('/api/ollama/pull', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ model }),
  })
}
