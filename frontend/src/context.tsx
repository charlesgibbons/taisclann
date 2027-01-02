import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { get, setCsrfToken, setOnUnauthorised, type FactSheetType, type RelationType } from './api'

export interface AuthConfig {
  needsSetup: boolean
  organisationName: string
  oidcEnabled: boolean
  oidcName: string
  providers?: { id: string; name: string }[]
  ssoOnly?: boolean
  version: string
  setupTokenRequired?: boolean
  // Optional parts of Taisclann that are turned off on this server.
  modulesOff?: string[]
}

export interface Me {
  id: string
  email: string
  displayName: string
  roles: string[]
  permissions: string[]
  csrfToken: string
  authVia: string
  organisationName: string
  // How the second factor was given, and whether the person (an
  // administrator) must set one up before they can do anything else.
  mfa?: string
  mfaSetupRequired?: boolean
}

interface AppState {
  config: AuthConfig | null
  me: Me | null
  loading: boolean
  refresh: () => Promise<void>
  can: (perm: string) => boolean
  // Whether an optional part of Taisclann is turned on.
  on: (module: string) => boolean
  types: FactSheetType[]
  relationTypes: RelationType[]
  typeOf: (key: string) => FactSheetType | undefined
  relationLabel: (key: string, direction: 'out' | 'in') => string
  reloadMetamodel: () => Promise<void>
}

const Ctx = createContext<AppState | null>(null)

export function AppProvider({ children }: { children: ReactNode }) {
  const [config, setConfig] = useState<AuthConfig | null>(null)
  const [me, setMe] = useState<Me | null>(null)
  const [loading, setLoading] = useState(true)
  const [types, setTypes] = useState<FactSheetType[]>([])
  const [relationTypes, setRelationTypes] = useState<RelationType[]>([])

  const reloadMetamodel = useCallback(async () => {
    const mm = await get<{ types: FactSheetType[]; relationTypes: RelationType[] }>('/api/metamodel')
    setTypes(mm.types)
    setRelationTypes(mm.relationTypes)
  }, [])

  const refresh = useCallback(async () => {
    setLoading(true)
    try {
      const cfg = await get<AuthConfig>('/api/auth/config')
      setConfig(cfg)
      try {
        const m = await get<Me>('/api/auth/me')
        setCsrfToken(m.csrfToken)
        setMe(m)
        if (!m.mfaSetupRequired) await reloadMetamodel()
      } catch {
        setCsrfToken('')
        setMe(null)
      }
    } finally {
      setLoading(false)
    }
  }, [reloadMetamodel])

  useEffect(() => {
    setOnUnauthorised(() => {
      setMe(null)
      setCsrfToken('')
    })
    void refresh()
  }, [refresh])

  const value = useMemo<AppState>(
    () => ({
      config,
      me,
      loading,
      refresh,
      can: (p) => !!me?.permissions.includes(p),
      on: (m) => !config?.modulesOff?.includes(m),
      types,
      relationTypes,
      typeOf: (k) => types.find((t) => t.key === k),
      relationLabel: (k, dir) => {
        const r = relationTypes.find((x) => x.key === k)
        if (!r) return k
        return dir === 'out' ? r.label : r.inverse
      },
      reloadMetamodel,
    }),
    [config, me, loading, refresh, types, relationTypes, reloadMetamodel],
  )
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function useApp() {
  const v = useContext(Ctx)
  if (!v) throw new Error('useApp outside provider')
  return v
}

// Completeness is LeanIX-style: the share of a type's recommended fields
// that have a value. It is a nudge, never a validation rule.
export function completeness(t: FactSheetType | undefined, data: Record<string, any>): number {
  if (!t) return 0
  const rec = t.fields.filter((f) => f.recommended)
  if (rec.length === 0) return 1
  const filled = rec.filter((f) => {
    const v = data[f.key]
    if (v === undefined || v === null || v === '') return false
    if (Array.isArray(v)) return v.length > 0
    return true
  })
  return filled.length / rec.length
}

export function display(v: unknown): string {
  if (v === undefined || v === null) return ''
  if (Array.isArray(v)) return v.join(', ')
  if (typeof v === 'object') return JSON.stringify(v)
  return String(v)
}

export function timeAgo(iso: string | undefined): string {
  if (!iso) return ''
  const s = (Date.now() - new Date(iso).getTime()) / 1000
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`
  return new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
}
