import { useCallback, useEffect, useState } from 'react'

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

type Opts = { method?: string; json?: unknown; form?: FormData }

export async function api<T = unknown>(path: string, { method = 'GET', json, form }: Opts = {}): Promise<T> {
  const headers: Record<string, string> = { 'X-Requested-With': 'originx' }
  if (json !== undefined) headers['Content-Type'] = 'application/json'
  const res = await fetch(path, {
    method, headers, credentials: 'same-origin',
    body: form ?? (json !== undefined ? JSON.stringify(json) : undefined),
  })
  if (!res.ok) {
    let msg = `Request failed (${res.status})`
    try {
      const body = await res.json()
      if (typeof body.detail === 'string') msg = body.detail
      else if (Array.isArray(body.detail)) msg = body.detail.map((d: { msg: string }) => d.msg).join('; ')
    } catch { /* non-JSON error body */ }
    if (res.status === 401 && !path.startsWith('/api/auth/')) window.dispatchEvent(new Event('originx:unauthorized'))
    throw new ApiError(res.status, msg)
  }
  const type = res.headers.get('content-type') ?? ''
  return (type.includes('application/json') ? res.json() : res.blob()) as Promise<T>
}

export function useApi<T>(path: string | null) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(Boolean(path))
  const [tick, setTick] = useState(0)
  const reload = useCallback(() => setTick((t) => t + 1), [])

  useEffect(() => {
    if (!path) return
    let live = true
    setLoading(true)
    api<T>(path)
      .then((d) => { if (live) { setData(d); setError(null) } })
      .catch((e: Error) => { if (live) setError(e.message) })
      .finally(() => { if (live) setLoading(false) })
    return () => { live = false }
  }, [path, tick])

  return { data, error, loading, reload }
}

export async function downloadReport(id: string) {
  const blob = await api<Blob>(`/api/reports/${id}/download`)
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `ORIGINX-${id}.pdf`
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 2000)
}
