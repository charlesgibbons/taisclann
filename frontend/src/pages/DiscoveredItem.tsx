import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { get, post, type Doc } from '../api'
import { display, timeAgo, useApp } from '../context'
import { ErrorNote, TypeBadge } from '../components/ui'
import AppProfile, { type Profile } from '../components/AppProfile'

interface Rec {
  id: string
  source: string
  type: string
  key: string
  name: string
  status: 'pending' | 'approved' | 'rejected'
  proposal?: 'create' | 'link'
  candidateId?: string
  candidateName?: string
  factSheetId?: string
  data: Record<string, any>
  current?: Record<string, any>
  environmentName?: string
  environmentUnknown?: boolean
  firstSeen: string
  lastSeen: string
}

const APP_TYPES = ['application', 'saas']

// A discovered item shown as the fact sheet it would become, with the
// decisions a reviewer makes before approving it.
export default function DiscoveredItem() {
  const { id } = useParams()
  const nav = useNavigate()
  const { typeOf } = useApp()
  const [p, setP] = useState<(Profile & { record: Rec; factSheetId?: string }) | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [action, setAction] = useState<'create' | 'link' | 'other'>('create')
  const [other, setOther] = useState<{ id: string; name: string } | null>(null)
  const [q, setQ] = useState('')
  const [hits, setHits] = useState<{ type: string; id: string; name: string }[]>([])
  const [orgs, setOrgs] = useState<Doc[]>([])
  const [caps, setCaps] = useState<Doc[]>([])
  const [owner, setOwner] = useState('')
  const [chosenCaps, setChosenCaps] = useState<string[]>([])
  const [capFilter, setCapFilter] = useState('')
  const [criticality, setCriticality] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    get<Profile & { record: Rec }>(`/api/discovery/items/${id}/profile`).then((r) => {
      setP(r)
      setAction(r.record.proposal === 'link' ? 'link' : 'create')
    }).catch((e) => setError(e.message))
  }, [id])
  useEffect(load, [load])
  useEffect(() => {
    get<{ items: Doc[] }>('/api/fs/organisation?limit=500&sort=name').then((r) => setOrgs(r.items)).catch(() => {})
    get<{ items: Doc[] }>('/api/fs/business_capability?limit=500&sort=name').then((r) => setCaps(r.items)).catch(() => {})
  }, [])
  useEffect(() => {
    if (action !== 'other' || q.trim().length < 2 || !p) return setHits([])
    const t = setTimeout(() => get<typeof hits>(`/api/search?type=${p.record.type}&q=${encodeURIComponent(q)}`).then(setHits).catch(() => {}), 200)
    return () => clearTimeout(t)
  }, [q, action, p])

  const rec = p?.record
  const type = rec ? typeOf(rec.type) : undefined
  const critOptions = useMemo(() => type?.fields.find((f) => f.key === 'criticality')?.options ?? [], [type])
  if (!p || !rec) return <div>{error ? <ErrorNote error={error} /> : <p className="muted">Loading…</p>}</div>
  const isApp = APP_TYPES.includes(rec.type)
  const label = (k: string) => type?.fields.find((f) => f.key === k)?.label ?? k

  const approve = async () => {
    setBusy(true)
    setError(null)
    try {
      const body: Record<string, any> = { action: action === 'other' ? 'link' : action }
      if (action === 'other') {
        if (!other) throw new Error('Choose the fact sheet to link to')
        body.factSheetId = other.id
      }
      const fields: Record<string, any> = {}
      if (criticality) fields.criticality = criticality
      if (Object.keys(fields).length) body.fields = fields
      const relations = chosenCaps.map((c) => ({ type: 'supports_capability', toType: 'business_capability', toId: c }))
      if (owner) relations.push({ type: 'owned_by', toType: 'organisation', toId: owner })
      if (relations.length) body.relations = relations
      const r = await post<Rec>(`/api/discovery/items/${rec.id}/approve`, body)
      nav(`/fs/${r.type}/${r.factSheetId}`)
    } catch (e: any) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }
  const reject = async () => {
    try { await post(`/api/discovery/items/${rec.id}/reject`, {}); nav('/discovery') } catch (e: any) { setError(e.message) }
  }

  return (
    <div>
      <p className="small"><Link to="/discovery">← Discovery</Link></p>
      <div className="fs-head" style={{ borderLeftColor: type?.colour }}>
        <div>
          <TypeBadge type={rec.type} />
          <h1>{rec.name} <span className={'status-pill ' + (rec.status === 'pending' ? 'warn' : rec.status === 'approved' ? 'good' : '')}>{rec.status === 'pending' ? 'Awaiting review' : rec.status}</span></h1>
          <p className="muted small">
            From <Link to={`/discovery/connections/${rec.source}`}>{rec.source}</Link> · key {rec.key} · first seen {timeAgo(rec.firstSeen)} · last seen {timeAgo(rec.lastSeen)}
            {rec.environmentName && <> · environment <strong>{rec.environmentName}</strong></>}
            {rec.environmentUnknown && <> · <strong className="missing">environment unknown</strong></>}
          </p>
        </div>
        {rec.status === 'approved' && p.factSheetId && <div className="fs-head-right"><Link className="btn primary" to={`/fs/${rec.type}/${p.factSheetId}`}>Open fact sheet</Link></div>}
      </div>
      <ErrorNote error={error} />

      {rec.status === 'pending' && (
        <section className="card approve-panel">
          <div className="card-head"><h2>Approve</h2></div>
          <div className="grid2">
            <fieldset className="plain">
              <legend>Add it to the register as</legend>
              <label className="check"><input type="radio" checked={action === 'create'} onChange={() => setAction('create')} /> A new {type?.label.toLowerCase() ?? rec.type}</label>
              {rec.candidateId && <label className="check"><input type="radio" checked={action === 'link'} onChange={() => setAction('link')} /> The same as <Link to={`/fs/${rec.type}/${rec.candidateId}`}>{rec.candidateName}</Link> (matched)</label>}
              <label className="check"><input type="radio" checked={action === 'other'} onChange={() => setAction('other')} /> The same as another fact sheet…</label>
              {action === 'other' && (
                <div className="pick-inline">
                  <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={`Search ${type?.plural.toLowerCase() ?? ''}`} aria-label="Search fact sheets" />
                  <div className="pick-list">
                    {hits.map((h) => <button key={h.id} className={other?.id === h.id ? 'on' : ''} onClick={() => setOther(h)}>{h.name}</button>)}
                  </div>
                  {other && <p className="small">Link to <strong>{other.name}</strong></p>}
                </div>
              )}
              {action !== 'create' && <p className="muted small">Values a person already set on that fact sheet are kept; differences wait under “Changes to review”.</p>}
            </fieldset>
            {isApp && (
              <div className="form-col">
                <label>Criticality
                  <select value={criticality} onChange={(e) => setCriticality(e.target.value)}>
                    <option value="">Leave unset</option>
                    {critOptions.map((o) => <option key={o}>{o}</option>)}
                  </select>
                </label>
                <label>Owned by
                  <select value={owner} onChange={(e) => setOwner(e.target.value)}>
                    <option value="">Leave unset</option>
                    {orgs.map((o) => <option key={o.id} value={o.id}>{o.data.name}</option>)}
                  </select>
                </label>
                <div>
                  <span className="label">Functions it supports</span>
                  <input value={capFilter} onChange={(e) => setCapFilter(e.target.value)} placeholder="Filter business capabilities" aria-label="Filter business capabilities" />
                  <div className="check-list scroll">
                    {caps.filter((c) => !capFilter || String(c.data.name).toLowerCase().includes(capFilter.toLowerCase())).map((c) => (
                      <label key={c.id} className="check">
                        <input type="checkbox" checked={chosenCaps.includes(c.id)} onChange={() => setChosenCaps(chosenCaps.includes(c.id) ? chosenCaps.filter((x) => x !== c.id) : [...chosenCaps, c.id])} />
                        {c.data.level && <span className="muted small">{c.data.level}</span>} {c.data.name}
                      </label>
                    ))}
                    {caps.length === 0 && <p className="muted small">No business capabilities in the register yet.</p>}
                  </div>
                </div>
              </div>
            )}
          </div>
          <div className="modal-foot">
            <button className="btn ghost danger" onClick={reject} disabled={busy}>Reject</button>
            <button className="btn primary" onClick={approve} disabled={busy}>Approve</button>
          </div>
        </section>
      )}

      {isApp && <AppProfile p={p} underReview={rec.status === 'pending'} />}

      <section className="card">
        <div className="card-head"><h2>Discovered attributes</h2></div>
        <table className="table compact diff">
          <thead><tr><th>Attribute</th>{rec.current && <th>In Taisclann now</th>}<th>Discovered</th></tr></thead>
          <tbody>
            {Object.keys(rec.data).filter((k) => k !== 'departmentUsers').map((k) => {
              const cur = rec.current?.[k]
              const same = rec.current && JSON.stringify(cur) === JSON.stringify(rec.data[k])
              return (
                <tr key={k} className={rec.current && !same ? (cur === undefined || cur === '' ? 'diff-add' : 'diff-change') : ''}>
                  <td>{label(k)}</td>
                  {rec.current && <td>{display(cur) || <span className="muted">—</span>}</td>}
                  <td>{display(rec.data[k])}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
        {!isApp && p.interactions.length > 0 && (
          <>
            <h3>Relations it reports</h3>
            <ul>{p.interactions.map((r, i) => <li key={i}>{r.label} <TypeBadge type={r.otherType} small /> {r.otherName}{r.pending && <span className="muted small"> (awaiting review)</span>}</li>)}</ul>
          </>
        )}
      </section>
    </div>
  )
}
