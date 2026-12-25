import { get } from '../../api'

export interface Command { id: string; kind: string; at: string; by?: string; status?: string; detail?: string; doneAt?: string }

export interface Probe {
  id: string
  hostname?: string
  hostId: string
  status: 'enrolled' | 'online' | 'reporting' | 'silent' | 'disabled' | 'removed'
  group: string
  os?: string
  osVersion?: string
  ipAddress?: string
  version?: string
  platform?: string
  source: string
  keyName?: string
  enrolledAt?: string
  lastSeen?: string
  lastCheck?: string
  keyChangedAt?: string
  updateOffered?: string
  deploymentId?: string
  lastResult?: { new: number; updated: number; unchanged: number; missing: number; relations: number; errors: number }
  warnings?: string[]
  commands: Command[]
  history: Command[]
}

export interface EnrolKey {
  id: string
  name: string
  source: string
  group: string
  state: 'active' | 'revoked' | 'expired' | 'used up'
  expiresAt: string
  maxHosts: number
  used: number
  createdAt: string
  lastUsed?: string
  deploymentId?: string
}

export interface Download { os: string; arch: string; label: string; size: number; path: string }

export interface ProbeList { probes: Probe[]; keys: EnrolKey[]; pinned: boolean; downloads: Download[]; serverVersion: string; curlPin: string }

export interface Group {
  id: string
  name: string
  description: string
  everyHours: number
  collect: { services: boolean; network: boolean; software: boolean; patch: boolean }
  updates: 'auto' | 'hold'
  probes: number
}

export interface Target { host: string; status: 'pending' | 'running' | 'succeeded' | 'failed'; detail?: string; os?: string; hostKey?: string }

export interface Deployment {
  id: string
  collectorId: string
  collectorName?: string
  port: number
  user: string
  auth: string
  sudo: boolean
  group: string
  url: string
  status: 'draft' | 'queued' | 'running' | 'finished' | 'cancelled'
  createdAt: string
  createdBy?: string
  startedAt?: string
  finishedAt?: string
  targets?: Target[]
  counts?: Record<string, number>
}

export const loadGroups = () => get<{ groups: Group[]; serverVersion: string }>('/api/agent-groups')

export const PROBE_STATUS: Record<string, [string, string]> = {
  enrolled: ['warn', 'Enrolled, not reported yet'],
  online: ['good', 'Online'],
  reporting: ['good', 'Reporting'],
  silent: ['bad', 'Silent'],
  disabled: ['', 'Disabled'],
  removed: ['', 'Removed from the server'],
}

export const day = (iso?: string) => iso ? new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : '—'

export const COLLECT_LABELS: [keyof Group['collect'], string][] = [
  ['services', 'Running services'],
  ['network', 'Listening ports and connections'],
  ['software', 'Installed software'],
  ['patch', 'Updates and patch state'],
]

/** Saves text as a file. */
export function saveText(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
