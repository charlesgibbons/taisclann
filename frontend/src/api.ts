// Thin fetch wrapper. Cookies carry the session; state-changing requests
// also send the per-session CSRF token.

let csrfToken = ''
export function setCsrfToken(t: string) {
  csrfToken = t
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

let onUnauthorised: () => void = () => {}
export function setOnUnauthorised(fn: () => void) {
  onUnauthorised = fn
}

export async function api<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken
  const res = await fetch(path, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const text = await res.text()
  let data: any = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = null
  }
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/api/auth/')) onUnauthorised()
    throw new ApiError(res.status, data?.error ?? `Request failed (${res.status})`)
  }
  return data as T
}

export const get = <T = any>(p: string) => api<T>('GET', p)
export const post = <T = any>(p: string, b?: unknown) => api<T>('POST', p, b ?? {})
export const put = <T = any>(p: string, b?: unknown) => api<T>('PUT', p, b ?? {})
export const del = <T = any>(p: string) => api<T>('DELETE', p)

// Downloads go through fetch so the session cookie and audit apply, then are
// saved from a blob.
export async function download(path: string) {
  const res = await fetch(path, { credentials: 'same-origin' })
  if (!res.ok) {
    let msg = `Export failed (${res.status})`
    try {
      msg = (await res.json()).error ?? msg
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, msg)
  }
  const blob = await res.blob()
  const cd = res.headers.get('Content-Disposition') ?? ''
  const name = /filename="([^"]+)"/.exec(cd)?.[1] ?? 'taisclann-export'
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 5000)
}

export interface Doc {
  id: string
  collection: string
  data: Record<string, any>
  version: number
  createdAt: string
  updatedAt: string
  createdBy: string
  updatedBy: string
}

export interface Field {
  key: string
  label: string
  type: 'text' | 'textarea' | 'select' | 'number' | 'date' | 'tags' | 'reference' | 'url'
  options?: string[]
  refType?: string
  recommended?: boolean
  sensitive?: boolean
  help?: string
  group?: string
}

export interface FactSheetType {
  key: string
  label: string
  plural: string
  colour: string
  icon: string
  group: string
  description?: string
  fields: Field[]
  order: number
}

export interface RelationType {
  key: string
  label: string
  inverse: string
}

export interface Relation {
  id: string
  type: string
  direction: 'out' | 'in'
  otherType: string
  otherId: string
  otherName: string
  description?: string
  source?: string
  redundancyGroup?: string
  canBeRedundant?: boolean
}

export interface GraphData {
  nodes: { id: string; docId: string; type: string; name: string; criticality?: string; lifecycle?: string }[]
  edges: { id: string; from: string; to: string; type: string; description?: string }[]
  truncated: boolean
}

export interface Finding {
  id: string
  rule: string
  severity: 'high' | 'medium' | 'low' | 'info'
  title: string
  detail: string
  type: string
  docId: string
  docName: string
}
