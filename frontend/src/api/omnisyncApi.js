export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000'

async function requestJson(path, options) {
  const response = await fetch(`${API_BASE_URL}${path}`, options)
  if (!response.ok) throw new Error(`HTTP ${response.status}`)
  return response.json()
}

export function fetchLogs(signal) {
  return requestJson('/api/logs', { signal })
}

export function postBlockIp({ ip, peakCount, vendors }) {
  return requestJson('/api/response/block-ip', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip, peak_count: peakCount ?? null, vendors: vendors ?? [] }),
  })
}

export async function fetchResponseHistory(signal) {
  const payload = await requestJson('/api/response/history', { signal })
  return Array.isArray(payload?.history) ? payload.history : []
}
