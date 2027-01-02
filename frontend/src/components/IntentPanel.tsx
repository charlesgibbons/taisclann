import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { get } from '../api'
import { ErrorNote, TypeBadge } from './ui'

export interface Ref { type: string; id: string; name: string; criticality?: string; level?: string; dataClassification?: string }
export interface Step extends Ref { via?: string }
interface Impact {
  record: Ref
  applications: Ref[]
  capabilities: Ref[]
  organisations: Ref[]
  other?: Ref[]
  paths: Step[][]
  atRisk?: Ref[]
  highestCriticality?: string
  specialCategoryData: boolean
  owners?: string[]
  stake: number
  truncatedPaths?: boolean
}
interface Deps { record: Ref; needs: Ref[]; paths: Step[][]; oneOf?: { record: Ref; relation: string; group: string; members: Ref[] }[] }

const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`

export function Path({ steps }: { steps: Step[] }) {
  return (
    <li className="intent-path">
      {steps.map((s, i) => (
        <span key={s.type + s.id} className="intent-step">
          {i > 0 && <span className="via">{s.via} →</span>}
          <Link to={`/fs/${s.type}/${s.id}`} className="fs-link"><TypeBadge type={s.type} small /> {s.name}</Link>
          {s.criticality && i > 0 && <span className="pill pill-crit">{s.criticality.split(' ')[0]}</span>}
        </span>
      ))}
    </li>
  )
}

// What depends on a record, and why: the paths from it up to the
// capabilities and organisations that rely on it, and what it needs.
export default function IntentPanel({ type, id, show = 'both' }: { type: string; id: string; show?: 'impact' | 'needs' | 'both' }) {
  const [data, setData] = useState<{ impact: Impact; dependencies: Deps } | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    setData(null)
    get<{ impact: Impact; dependencies: Deps }>(`/api/intent/${type}/${id}`).then(setData).catch((e) => setError(e.message))
  }, [type, id])
  if (error) return <ErrorNote error={error} />
  if (!data) return <p className="muted">Loading…</p>
  const im = data.impact
  const nothing = im.applications.length === 0 && im.capabilities.length === 0 && im.organisations.length === 0 && !im.atRisk?.length
  const refLink = (r: Ref) => <Link key={r.type + r.id} to={`/fs/${r.type}/${r.id}`} className="fs-link"><TypeBadge type={r.type} small /> {r.name}</Link>
  return (
    <>
      {show !== 'needs' && <section className="card">
        <h2>What depends on it</h2>
        {nothing ? (
          <p className="muted">Nothing recorded depends on it. Link it to the applications, capabilities or organisations it serves to see its impact here.</p>
        ) : (
          <>
            <div className="intent-summary">
              {im.highestCriticality && <span className="pill pill-crit">{im.highestCriticality}</span>}
              {im.specialCategoryData && <span className="pill pill-special">Special category data</span>}
              <span className="chip pack-count">{plural(im.applications.length, 'application')}</span>
              <span className="chip pack-count">{plural(im.capabilities.length, 'capability', 'capabilities')}</span>
              <span className="chip pack-count">{plural(im.organisations.length, 'organisation')}</span>
              <span className="chip pack-count" title="0 to 10: the criticality of what depends on it, special category data, and how much relies on it">Stake {im.stake}/10</span>
            </div>
            {im.owners && im.owners.length > 0 && <p className="small"><span className="muted">Owners to involve:</span> {im.owners.join(', ')}</p>}
            {im.atRisk && im.atRisk.length > 0 && (
              <div className="note at-risk">
                <strong>At risk if this fails: </strong>
                {im.atRisk.map((r, i) => <span key={r.type + r.id}>{i > 0 && ', '}{refLink(r)}</span>)}
                <div className="small muted">They need one of several, this among them: they keep working on the others, but with no spare.</div>
              </div>
            )}
            {im.paths.length > 0 && <h3>Why it exists</h3>}
            <ul className="intent-paths">{im.paths.map((p, i) => <Path key={i} steps={p} />)}</ul>
            {im.truncatedPaths && <p className="muted small">Showing the first 25 paths.</p>}
          </>
        )}
      </section>}
      {show !== 'impact' && <section className="card">
        <h2>What it needs</h2>
        {data.dependencies.needs.length === 0 ? <p className="muted">Nothing recorded.</p> : (
          <ul className="intent-paths">{data.dependencies.paths.map((p, i) => <Path key={i} steps={p} />)}</ul>
        )}
        {(data.dependencies.oneOf ?? []).map((g) => (
          <p key={g.record.id + g.relation + g.group} className="small">
            <span className="pill">one of</span> {refLink(g.record)} needs one of {g.members.map((m, i) => <span key={m.type + m.id}>{i > 0 && (i === g.members.length - 1 ? ' or ' : ', ')}{refLink(m)}</span>)} <span className="muted">({g.group})</span>
          </p>
        ))}
      </section>}
    </>
  )
}
