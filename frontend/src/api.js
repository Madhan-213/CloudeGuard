const DEFAULT_BASE = import.meta.env.VITE_API_BASE_URL || ''
const API_KEY_STORAGE = 'cloudguard_api_key'

export function getStoredApiKey() {
  return sessionStorage.getItem(API_KEY_STORAGE) || import.meta.env.VITE_API_KEY || ''
}

export function setStoredApiKey(key) {
  if (key && key.trim()) {
    sessionStorage.setItem(API_KEY_STORAGE, key.trim())
  } else {
    sessionStorage.removeItem(API_KEY_STORAGE)
  }
}

async function request(path, options = {}) {
  const apiKey = getStoredApiKey()
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  }
  if (apiKey) {
    headers['X-API-Key'] = apiKey
  }

  const res = await fetch(`${DEFAULT_BASE}${path}`, {
    ...options,
    headers,
  })

  if (!res.ok) {
    let message = `Request failed (${res.status})`
    try {
      const body = await res.json()
      message = body.detail || body.error || message
    } catch {
      // ignore non-JSON error
    }
    const err = new Error(message)
    err.status = res.status
    throw err
  }
  return res.json()
}

export const api = {
  health: () => request('/api/health'),
  getSettings: () => request('/api/settings'),
  getAwsIdentity: (params = {}) => {
    const qs = new URLSearchParams(params).toString()
    return request(`/api/aws/identity${qs ? `?${qs}` : ''}`)
  },
  validateAws: (payload) =>
    request('/api/aws/validate', { method: 'POST', body: JSON.stringify(payload) }),
  startScan: (payload) =>
    request('/api/scans', { method: 'POST', body: JSON.stringify(payload) }),
  listScans: (params = {}) => {
    const qs = new URLSearchParams(params).toString()
    return request(`/api/scans${qs ? `?${qs}` : ''}`)
  },
  getScan: (scanId) => request(`/api/scans/${encodeURIComponent(scanId)}`),
  getScanStatus: (scanId) => request(`/api/scans/${encodeURIComponent(scanId)}/status`),
  listFindings: (params = {}) => {
    const clean = Object.fromEntries(
      Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '' && v !== 'all')
    )
    const qs = new URLSearchParams(clean).toString()
    return request(`/api/findings${qs ? `?${qs}` : ''}`)
  },
  getFinding: (id) => request(`/api/findings/${encodeURIComponent(id)}`),
  updateFindingStatus: (id, status) =>
    request(`/api/findings/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  getDashboardSummary: (params = {}) => {
    const clean = Object.fromEntries(
      Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '' && v !== 'all')
    )
    const qs = new URLSearchParams(clean).toString()
    return request(`/api/dashboard/summary${qs ? `?${qs}` : ''}`)
  },
  downloadReport: async (scanId, format) => {
    const apiKey = getStoredApiKey()
    const headers = apiKey ? { 'X-API-Key': apiKey } : {}
    const res = await fetch(`${DEFAULT_BASE}/api/reports/${encodeURIComponent(scanId)}/${format}`, {
      headers,
    })
    if (!res.ok) {
      throw new Error(`Failed to download ${format.toUpperCase()} report (${res.status})`)
    }
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `cloudguard-${scanId}.${format}`
    document.body.appendChild(link)
    link.click()
    link.remove()
    URL.revokeObjectURL(url)
  },
}
