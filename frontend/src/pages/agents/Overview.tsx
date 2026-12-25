import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { get } from '../../api'
import { timeAgo, useApp } from '../../context'
import { ErrorNote } from '../../components/ui'
import type { Collector } from '../admin/Collectors'
import { loadGroups, PROBE_STATUS, type Deployment, type Group, type ProbeList } from './shared'

export default function AgentsOverview() {
  const { can } = useApp()
  const [probes, setProbes] = useState<ProbeList | null>(null)
  const [collectors, setCollectors] = useState<Collector[]>([])
  const [groups, setGroups] = useState<Group[]>([])
  const [deps, setDeps] = useState<Deployment[]>([])
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    const load = () => {
      get<ProbeList>('/api/probes').then(setProbes).catch((e) => setError(e.message))
      get<{ items: Collector[] }>('/api/collectors').then((r) => setCollectors(r.items)).catch(() => {})
      loadGroups().then((r) => setGroups(r.groups)).catch(() => {})
      get<{ items: Deployment[] }>('/api/deployments').then((r) => setDeps(r.items)).catch(() => {})
    }
    load()
    const t = setInterval(load, 20000)
    return () => clearInterval(t)
  }, [])
  const ps = probes?.probes ?? []
  const by = (st: string) => ps.filter((p) => p.status === st).length
  const live = by('online') + by('reporting')
  const versions = new Map<string, number>()
  ps.filter((p) => p.status !== 'removed').forEach((p) => versions.set(p.version ?? 'unknown', (versions.get(p.version ?? 'unknown') ?? 0) + 1))
  const behind = ps.filter((p) => p.status !== 'removed' && p.version && p.version !== probes?.serverVersion).length
  const onlineCollectors = collectors.filter((c) => c.status === 'online').length

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Agents</h1>
          <p className="muted">
            Probes run on servers and report what only the server can see. Collectors run connections to other systems from inside your networks.
            Deploy probes from here, group them, and tell them what to read and when.
          </p>
        </div>
        {can('collectors:manage') && <Link className="btn primary" to="/agents/deploy">＋ Deploy probes</Link>}
      </div>
      <ErrorNote error={error} />
      <div className="tiles">
        <Link to="/agents/probes" className="tile" style={{ borderTopColor: '#2f8f5b' }}><span className="tile-num">{live}</span><span>Probes reporting</span></Link>
        <Link to="/agents/probes?status=silent" className="tile" style={{ borderTopColor: '#b8323f' }}><span className="tile-num">{by('silent')}</span><span>Probes silent</span></Link>
        <Link to="/agents/probes" className="tile" style={{ borderTopColor: '#c77d0a' }}><span className="tile-num">{behind}</span><span>Probes on an older version</span></Link>
        <Link to="/agents/collectors" className="tile" style={{ borderTopColor: '#2559c4' }}><span className="tile-num">{onlineCollectors} / {collectors.length}</span><span>Collectors online</span></Link>
      </div>
      <div className="grid2">
        <section className="card">
          <h2 className="section-title">Groups</h2>
          {groups.length === 0 ? <p className="muted">None yet.</p> : (
            <ul className="plain-list">
              {groups.map((g) => (
                <li key={g.id}>
                  <Link to="/agents/groups">{g.name}</Link> <span className="muted small">
                    {g.probes} {g.probes === 1 ? 'probe' : 'probes'} · every {g.everyHours} h · {g.updates === 'auto' ? 'updates itself' : 'updates held'}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section className="card">
          <h2 className="section-title">Probe versions</h2>
          {versions.size === 0 ? <p className="muted">No probes yet.</p> : (
            <ul className="plain-list">
              {[...versions.entries()].sort().map(([v, n]) => (
                <li key={v}><code>{v}</code> <span className="muted small">{n} {n === 1 ? 'host' : 'hosts'}{v === probes?.serverVersion ? ' · current' : ''}</span></li>
              ))}
            </ul>
          )}
          <p className="muted small">This Taisclann serves version <code>{probes?.serverVersion}</code>. Probes in groups that update themselves move to it on their next check.</p>
        </section>
        <section className="card">
          <h2 className="section-title">Status</h2>
          <ul className="plain-list">
            {Object.entries(PROBE_STATUS).map(([k, [cls, label]]) => (
              <li key={k}><span className={'status-pill ' + cls}>{label}</span> {by(k)}</li>
            ))}
          </ul>
        </section>
        <section className="card">
          <h2 className="section-title">Recent deployments</h2>
          {deps.length === 0 ? <p className="muted">None yet.</p> : (
            <ul className="plain-list">
              {deps.slice(0, 5).map((d) => (
                <li key={d.id}>
                  <Link to={`/agents/deploy?d=${d.id}`}>{new Date(d.createdAt).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })}</Link>{' '}
                  <span className="muted small">{d.status} · {d.counts?.succeeded ?? 0} done, {d.counts?.failed ?? 0} failed · via {d.collectorName} · {timeAgo(d.createdAt)}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  )
}
