// Types for discovery adapters, connections, tests and runs.

export interface AdapterField {
  key: string
  label: string
  type: 'text' | 'secret' | 'number' | 'bool' | 'select' | 'multiselect' | 'textarea' | 'list' | 'url' | 'mapping' | 'file' | 'importPlan'
  required?: boolean
  default?: any
  help?: string
  placeholder?: string
  options?: string[]
  group?: string
  showIf?: string
}

export interface Manifest {
  name: string
  title: string
  category: string
  description: string
  version: string
  status: string
  types: string[]
  runs: 'collector' | 'either'
  fields: AdapterField[]
  permissions?: { name: string; detail: string }[]
  setup?: { title: string; language: string; body: string }[]
  connections?: number
  failing?: number
}

export interface Check { name: string; ok: boolean; detail?: string }

export interface EnvRule { field: string; op: 'equals' | 'prefix' | 'suffix' | 'contains' | 'regex'; value: string; environment: string }
export interface EnvSettings { mode: 'none' | 'fixed' | 'rules'; environment?: string; rules: EnvRule[]; useNaming: boolean }

export interface Run {
  id: string
  runId: string
  status: 'running' | 'ok' | 'failed' | 'suspect'
  trigger?: string
  startedAt: string
  finishedAt?: string
  durationMs?: number
  counts?: Record<string, number>
  itemsByType?: Record<string, number>
  errors?: string[]
  warnings?: string[]
  error?: string
  adapterVersion?: string
}

export interface Connection {
  name: string
  displayName?: string
  adapter?: string
  adapterTitle?: string
  managed: 'agent' | 'server' | 'manual'
  collectorId?: string
  collectorName?: string
  collectorStatus?: string
  schedule?: string
  enabled: boolean
  lastRunAt?: string
  lastRunStatus?: string
  lastError?: string
  lastResult?: Record<string, any>
  runRequestedAt?: string
  environmentRule?: EnvSettings
  autoApprove?: Record<string, string>
  authoritativeFields?: Record<string, string[]>
  lastChecks?: Check[]
  lastChecksAt?: string
  config?: Record<string, any>
  secretsSet?: string[]
  records?: Record<string, number>
  runs?: Run[]
  manifest?: Manifest
  version?: number
}

export interface PreviewRow {
  type: string
  key: string
  name: string
  data: Record<string, any>
  relations: number
  proposal?: 'create' | 'link'
  candidateId?: string
  candidateName?: string
  environmentName?: string
  environmentUnknown?: boolean
  problem?: string
}

export interface TestResult {
  id: string
  status: 'pending' | 'running' | 'done' | 'timeout'
  checks?: Check[]
  error?: string
  preview?: PreviewRow[]
}

export function fieldShown(f: AdapterField, values: Record<string, any>): boolean {
  if (!f.showIf) return true
  const [k, vals] = f.showIf.split('=')
  const cur = String(values[k] ?? '')
  return vals.split('|').includes(cur)
}

export function scheduleLabel(s?: string): string {
  if (!s) return 'Run by hand'
  const map: Record<string, string> = { '1h': 'Every hour', '6h': 'Every 6 hours', '24h': 'Daily', '168h': 'Weekly' }
  return map[s] ?? `Every ${s}`
}

export const RUN_STATUS: Record<string, [string, string]> = {
  ok: ['good', 'Succeeded'],
  failed: ['bad', 'Failed'],
  suspect: ['warn', 'Far fewer items than before'],
  running: ['', 'Running'],
}
