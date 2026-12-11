import { useCallback, useEffect, useRef, useState } from 'react'

export class ApiError extends Error {
  constructor(message, status) { super(message); this.status = status }
}

async function request(method, path, body, isForm = false) {
  const opts = { method, headers: {} }
  if (body !== undefined) {
    if (isForm) opts.body = body
    else { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body) }
  }
  let res
  try {
    res = await fetch(path, opts)
  } catch (e) {
    throw new ApiError('Backend unreachable. Is the API running on port 8000?', 0)
  }
  const text = await res.text()
  let data = null
  try { data = text ? JSON.parse(text) : null } catch { data = text }
  if (!res.ok) {
    const d = data && data.detail
    const msg = typeof d === 'string' ? d : Array.isArray(d) ? d.map(x => x.msg).join('; ') : `HTTP ${res.status}`
    throw new ApiError(msg, res.status)
  }
  return data
}

export const api = {
  get: (p) => request('GET', p),
  post: (p, b) => request('POST', p, b ?? {}),
  patch: (p, b) => request('PATCH', p, b),
  del: (p) => request('DELETE', p),
  upload: (p, form) => request('POST', p, form, true),
}

/** Load data with loading / error / reload; optional polling interval (ms). */
export function useApi(path, { interval = 0, deps = [], enabled = true } = {}) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(Boolean(path) && enabled)
  const alive = useRef(true)

  const load = useCallback(async (silent = false) => {
    if (!path || !enabled) return
    if (!silent) setLoading(true)
    try {
      const d = await api.get(path)
      if (alive.current) { setData(d); setError(null) }
    } catch (e) {
      if (alive.current) setError(e)
    } finally {
      if (alive.current) setLoading(false)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, enabled, ...deps])

  useEffect(() => {
    alive.current = true
    load()
    if (!interval) return () => { alive.current = false }
    const id = setInterval(() => load(true), interval)
    return () => { alive.current = false; clearInterval(id) }
  }, [load, interval])

  return { data, error, loading, reload: load, setData }
}

/** Run an async action with pending / error state. */
export function useAction(fn) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState(null)
  const run = useCallback(async (...args) => {
    setPending(true); setError(null)
    try { return await fn(...args) } catch (e) { setError(e); return undefined } finally { setPending(false) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fn])
  return { run, pending, error, setError }
}

export const CLASSES = ['Normal Traffic', 'DoS', 'Port Scanning', 'DDoS'] // fixed display/stack order
export const CLASS_COLOR = {
  'Normal Traffic': 'var(--class-normal)',
  DoS: 'var(--class-dos)',
  'Port Scanning': 'var(--class-scan)',
  DDoS: 'var(--class-ddos)',
}
export const FEATURES = [
  'Flow_IAT_Max', 'Bwd_Packet_Length_Min', 'Active_Min', 'Init_Win_bytes_backward', 'Bwd_Packets_s',
  'Packet_Length_Mean', 'Fwd_Header_Length', 'Fwd_IAT_Min', 'Flow_Bytes_s', 'Bwd_IAT_Total',
  'Max_Packet_Length', 'Min_Packet_Length', 'Flow_Packets_s', 'Total_Fwd_Packets', 'PSH_Flag_Count',
]
// Reference flows copied from attack_examples.txt (one per class).
export const SAMPLES = {
  'Normal Traffic': [5036429, 0, 0, 17922, 0.195249235, 2.4, 72, 85230, 2.342990816, 0, 6, 0, 0.780996939, 3, 1],
  DoS: [82900000, 0, 969, 235, 0.07227157, 854.5714286, 220, 1, 144.1095111, 144526, 4344, 0, 0.156588402, 7, 0],
  'Port Scanning': [29, 6, 0, 0, 34482.75862, 3.333333333, 24, 0, 275862.069, 0, 6, 2, 68965.51724, 1, 1],
  DDoS: [16986, 0, 0, 229, 250.9200401, 1162.7, 72, 1982, 486241.2178, 23879, 5840, 0, 376.3800602, 3, 1],
}
export const STRATEGY_LABEL = { weighted: 'Weighted', uniform: 'Uniform', median: 'Median', trimmed_mean: 'Trimmed mean' }

export const fmt = {
  pct: (v, d = 1) => (v == null || Number.isNaN(v) ? '—' : `${(v * 100).toFixed(d)}%`),
  num: (v, d = 2) => (v == null || Number.isNaN(v) ? '—' : Number(v).toLocaleString(undefined, { maximumFractionDigits: d })),
  sig: (v) => (v == null ? '—' : Math.abs(v) >= 1e5 || (Math.abs(v) < 1e-3 && v !== 0) ? Number(v).toExponential(2) : Number(v).toLocaleString(undefined, { maximumFractionDigits: 4 })),
  time: (iso) => (iso ? new Date(iso).toLocaleString() : '—'),
  clock: (iso) => (iso ? new Date(iso).toLocaleTimeString() : '—'),
  dur: (s) => {
    if (s == null) return '—'
    if (s < 60) return `${s.toFixed(0)}s`
    if (s < 3600) return `${Math.floor(s / 60)}m ${Math.floor(s % 60)}s`
    return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`
  },
}
