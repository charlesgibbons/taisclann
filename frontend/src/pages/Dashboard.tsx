import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { get } from '../api'
import { timeAgo, useApp } from '../context'
import { ErrorNote, TypeBadge } from '../components/ui'

interface Stats {
  byType: Record<string, number>
  relations: number
  applicationCriticality: Record<string, number>
  applicationLifecycle: Record<string, number>
  findings?: Record<string, number>
  recentChanges?: { at: string; action: string; collection: string; docId: string; docName: string; actorName: string }[]
}

function Bars({ data, order }: { data: Record<string, number>; order?: string[] }) {
  const keys = order ? [...order.filter((k) => k in data), ...Object.keys(data).filter((k) => !order.includes(k))] : Object.keys(data)
  const max = Math.max(1, ...Object.values(data))
  if (keys.length === 0) return <p className="muted">No applications yet.</p>
  return (
    <div className="bars">
      {keys.map((k) => (
        <div key={k} className="bar-row">
          <span className="bar-label">{k}</span>
          <div className="bar-track"><div className="bar-fill" style={{ width: `${(data[k] / max) * 100}%` }} /></div>
          <span className="bar-val">{data[k]}</span>
        </div>
      ))}
    </div>
  )
}

export default function Dashboard() {
  const { types, me, can } = useApp()
  const [stats, setStats] = useState<Stats | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    get<Stats>('/api/stats').then(setStats).catch((e) => setError(e.message))
  }, [])

  const total = stats ? Object.values(stats.byType).reduce((a, b) => a + b, 0) : 0

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Dashboard</h1>
          <p className="muted">Good to see you, {me?.displayName}. {total} fact sheets and {stats?.relations ?? 0} relations in the repository.</p>
        </div>
        {can('inventory:write') && <Link to="/add" className="btn primary">＋ Set up &amp; add</Link>}
      </div>
      <ErrorNote error={error} />
      <div className="tiles">
        {types.map((t) => (
          <Link key={t.key} to={`/inventory/${t.key}`} className="tile" style={{ borderTopColor: t.colour }}>
            <span className="tile-num">{stats?.byType[t.key] ?? '–'}</span>
            <span className="tile-label">{t.plural}</span>
          </Link>
        ))}
      </div>
      <div className="grid2">
        <section className="card">
          <h2>Application criticality</h2>
          {stats && <Bars data={stats.applicationCriticality} order={['C1 Business critical', 'C2 Important', 'C3 Supporting', 'C4 Non-essential', 'Not set']} />}
        </section>
        <section className="card">
          <h2>Application lifecycle</h2>
          {stats && <Bars data={stats.applicationLifecycle} order={['Plan', 'Phase in', 'Active', 'Phase out', 'End of life', 'Not set']} />}
        </section>
        {stats?.findings && (
          <section className="card">
            <h2>Findings</h2>
            <div className="sev-tiles">
              {(['high', 'medium', 'low', 'info'] as const).map((s) => (
                <Link key={s} to={`/findings?severity=${s}`} className={'sev-tile sev-' + s}>
                  <strong>{stats.findings?.[s] ?? 0}</strong>
                  <span>{s}</span>
                </Link>
              ))}
            </div>
            <p className="muted small">Hygiene checks run over the register: ownership, support dates, licence compliance, dangling DNS and more.</p>
          </section>
        )}
        <section className="card">
          <h2>Recent changes</h2>
          {(stats?.recentChanges ?? []).length === 0 && <p className="muted">Nothing yet.</p>}
          <ul className="changes">
            {(stats?.recentChanges ?? []).map((c, i) => (
              <li key={i}>
                <TypeBadge type={c.collection} small />{' '}
                {c.action === 'delete' ? <span>{c.docName}</span> : c.collection === 'relation' ? <span>{c.docName}</span> : <Link to={`/fs/${c.collection}/${c.docId}`}>{c.docName}</Link>}{' '}
                <span className="muted">{c.action}d by {c.actorName || 'system'} · {timeAgo(c.at)}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  )
}
