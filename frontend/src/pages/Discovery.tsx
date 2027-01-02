import { Fragment, useCallback, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { get, post } from '../api'
import { display, timeAgo, useApp } from '../context'
import { Empty, ErrorNote, Modal, TypeBadge } from '../components/ui'
import { ConnectionTable } from './Connections'
import { SetupCard } from './DiscoverySetup'
import type { Connection } from '../discoveryApi'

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
  stake?: number
  currentName?: string
  conflicts?: Record<string, { current: any; discovered: any; currentKind?: string; currentSource?: string }>
  relations?: { type: string; toType: string; toKey: string }[]
  firstSeen: string
  lastSeen: string
  missingSince?: string
  environmentName?: string
  environmentUnknown?: boolean
}

const VIEWS = [
  ['pending', 'To review'],
  ['conflicts', 'Changes to review'],
  ['missing', 'No longer seen'],
  ['rejected', 'Rejected'],
  ['sources', 'Connections'],
] as const

function Diff({ rec }: { rec: Rec }) {
  const { typeOf } = useApp()
  const label = (k: string) => typeOf(rec.type)?.fields.find((f) => f.key === k)?.label ?? k
  const keys = Object.keys(rec.data)
  return (
    <table className="table compact diff">
      <thead><tr><th>Attribute</th>{rec.current && <th>In Taisclann now</th>}<th>Discovered</th></tr></thead>
      <tbody>
        {keys.map((k) => {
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
  )
}

function LinkPicker({ rec, onClose, onDone }: { rec: Rec; onClose: () => void; onDone: () => void }) {
  const [q, setQ] = useState(rec.name)
  const [hits, setHits] = useState<{ type: string; id: string; name: string }[]>([])
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    if (q.trim().length < 2) return setHits([])
    const t = setTimeout(() => get<typeof hits>(`/api/search?type=${rec.type}&q=${encodeURIComponent(q)}`).then(setHits).catch(() => {}), 200)
    return () => clearTimeout(t)
  }, [q, rec.type])
  return (
    <Modal title={`Link “${rec.name}” to an existing fact sheet`} onClose={onClose}>
      <ErrorNote error={error} />
      <input value={q} onChange={(e) => setQ(e.target.value)} autoFocus placeholder="Search" />
      <div className="pick-list" style={{ marginTop: 8 }}>
        {hits.map((h) => (
          <button key={h.id} onClick={async () => {
            try { await post(`/api/discovery/items/${rec.id}/approve`, { action: 'link', factSheetId: h.id }); onDone() } catch (e: any) { setError(e.message) }
          }}><TypeBadge type={h.type} small /> {h.name}</button>
        ))}
        {hits.length === 0 && <p className="muted pad">No matching {rec.type.replace('_', ' ')} fact sheets.</p>}
      </div>
    </Modal>
  )
}

function Pending({ items, reload }: { items: Rec[]; reload: () => void }) {
  const [sel, setSel] = useState<string[]>([])
  const [open, setOpen] = useState<string | null>(null)
  const [linking, setLinking] = useState<Rec | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const act = async (fn: () => Promise<any>) => {
    setBusy(true)
    setError(null)
    try { await fn(); setSel([]); reload() } catch (e: any) { setError(e.message) } finally { setBusy(false) }
  }
  if (items.length === 0) return <Empty title="Nothing waiting for review"><p>New items from discovery sources appear here before they reach the register.</p></Empty>
  return (
    <>
      <ErrorNote error={error} />
      <div className="bulk-bar">
        <label className="check"><input type="checkbox" checked={sel.length === items.length} onChange={(e) => setSel(e.target.checked ? items.map((i) => i.id) : [])} /> Select all</label>
        <span className="muted">{sel.length} selected</span>
        <button className="btn small primary" disabled={!sel.length || busy} onClick={() => act(() => post('/api/discovery/bulk', { ids: sel, action: 'approve' }))}>Approve as proposed</button>
        <button className="btn small" disabled={!sel.length || busy} onClick={() => act(() => post('/api/discovery/bulk', { ids: sel, action: 'reject' }))}>Reject</button>
      </div>
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th></th><th>Discovered item</th><th>Source</th><th>Proposal</th><th>Last seen</th><th></th></tr></thead>
          <tbody>
            {items.map((r) => (
              <Fragment key={r.id}>
                <tr>
                  <td><input type="checkbox" checked={sel.includes(r.id)} onChange={() => setSel(sel.includes(r.id) ? sel.filter((x) => x !== r.id) : [...sel, r.id])} aria-label={`Select ${r.name}`} /></td>
                  <td>
                    <button className="link-btn" onClick={() => setOpen(open === r.id ? null : r.id)}>{open === r.id ? '▾' : '▸'}</button>{' '}
                    <TypeBadge type={r.type} small /> <Link to={`/discovery/items/${r.id}`}><strong>{r.name}</strong></Link>
                    {(r.stake ?? 0) > 0 && <span className="pill pill-crit" title="What is at stake: the criticality of what depends on the fact sheet it would change (0 to 10). The queue is in this order.">stake {r.stake}</span>}
                    <div className="muted small">{r.key}{r.relations?.length ? ` · ${r.relations.length} relation${r.relations.length === 1 ? '' : 's'}` : ''}
                      {r.environmentName && <> · {r.environmentName}</>}{r.environmentUnknown && <> · <strong className="missing">environment unknown</strong></>}</div>
                  </td>
                  <td>{r.source}</td>
                  <td>
                    {r.proposal === 'link'
                      ? <>Link to <Link to={`/fs/${r.type}/${r.candidateId}`}>{r.candidateName}</Link></>
                      : <>Create new</>}
                  </td>
                  <td className="muted nowrap">{timeAgo(r.lastSeen)}</td>
                  <td className="nowrap right">
                    <button className="btn small primary" disabled={busy} onClick={() => act(() => post(`/api/discovery/items/${r.id}/approve`, {}))}>
                      {r.proposal === 'link' ? 'Approve link' : 'Approve'}
                    </button>
                    {r.proposal === 'link' && <button className="btn small ghost" disabled={busy} onClick={() => act(() => post(`/api/discovery/items/${r.id}/approve`, { action: 'create' }))}>Create new instead</button>}
                    <button className="btn small ghost" onClick={() => setLinking(r)}>Link to…</button>
                    <button className="btn small ghost danger" disabled={busy} onClick={() => act(() => post(`/api/discovery/items/${r.id}/reject`, {}))}>Reject</button>
                  </td>
                </tr>
                {open === r.id && (
                  <tr className="detail-row"><td /><td colSpan={5}><Diff rec={r} />
                    {r.proposal === 'link' && <p className="muted small">Fields already set by a person are not overwritten when you approve the link; any differences are queued under “Changes to review”.</p>}
                  </td></tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
      {linking && <LinkPicker rec={linking} onClose={() => setLinking(null)} onDone={() => { setLinking(null); reload() }} />}
    </>
  )
}

function Changes({ items, reload }: { items: Rec[]; reload: () => void }) {
  const { typeOf } = useApp()
  const [error, setError] = useState<string | null>(null)
  if (items.length === 0) return <Empty title="No changes to review"><p>When discovery reports a value different from one a person set, it waits here instead of overwriting it.</p></Empty>
  const resolve = async (id: string, body: object) => {
    try { await post(`/api/discovery/items/${id}/changes`, body); reload() } catch (e: any) { setError(e.message) }
  }
  return (
    <>
      <ErrorNote error={error} />
      {items.map((r) => (
        <section key={r.id} className="card">
          <div className="card-head">
            <h2><TypeBadge type={r.type} small /> <Link to={`/fs/${r.type}/${r.factSheetId}`}>{r.currentName ?? r.name}</Link> <span className="muted small">from {r.source}</span>{(r.stake ?? 0) > 0 && <span className="pill pill-crit">stake {r.stake}</span>}</h2>
            <button className="btn small" onClick={() => resolve(r.id, { accept: Object.keys(r.conflicts ?? {}) })}>Accept all</button>
            <button className="btn small ghost" onClick={() => resolve(r.id, { dismiss: Object.keys(r.conflicts ?? {}) })}>Keep all current</button>
          </div>
          <table className="table compact diff">
            <thead><tr><th>Attribute</th><th>Current</th><th>Discovered by {r.source}</th><th></th></tr></thead>
            <tbody>
              {Object.entries(r.conflicts ?? {}).map(([k, c]) => (
                <tr key={k} className="diff-change">
                  <td>{typeOf(r.type)?.fields.find((f) => f.key === k)?.label ?? k}</td>
                  <td>{display(c.current)} <span className="muted small">{c.currentKind === 'discovered' ? `from ${c.currentSource}` : c.currentKind === 'import' ? 'imported' : 'set by a person'}</span></td>
                  <td>{display(c.discovered)}</td>
                  <td className="right nowrap">
                    <button className="btn small" onClick={() => resolve(r.id, { accept: [k] })}>Use discovered</button>
                    <button className="btn small ghost" onClick={() => resolve(r.id, { dismiss: [k] })}>Keep current</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ))}
    </>
  )
}

function SimpleList({ items, view, reload }: { items: Rec[]; view: 'missing' | 'rejected'; reload: () => void }) {
  const [error, setError] = useState<string | null>(null)
  if (items.length === 0) return <Empty title={view === 'missing' ? 'Everything approved was seen in the latest complete runs' : 'Nothing rejected'} />
  return (
    <>
      <ErrorNote error={error} />
      {view === 'missing' && <p className="muted">These were approved earlier but were not in their source's latest complete run. They may have been decommissioned. After 30 days they also appear in Findings.</p>}
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Item</th><th>Source</th><th>{view === 'missing' ? 'Missing since' : 'Last seen'}</th><th></th></tr></thead>
          <tbody>
            {items.map((r) => (
              <tr key={r.id}>
                <td><TypeBadge type={r.type} small /> {r.factSheetId ? <Link to={`/fs/${r.type}/${r.factSheetId}`}>{r.name}</Link> : r.name}</td>
                <td>{r.source}</td>
                <td className="muted">{timeAgo(view === 'missing' ? r.missingSince : r.lastSeen)}</td>
                <td className="right">
                  {view === 'rejected' && <button className="btn small" onClick={async () => {
                    try { await post(`/api/discovery/items/${r.id}/reopen`, {}); reload() } catch (e: any) { setError(e.message) }
                  }}>Return to review</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}

function Sources() {
  const [items, setItems] = useState<Connection[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => { get<{ items: Connection[] }>('/api/connections').then((r) => setItems(r.items)).catch((e) => setError(e.message)) }, [])
  return (
    <>
      <ErrorNote error={error} />
      <p><Link className="btn primary" to="/discovery/connections">＋ Connect a source</Link></p>
      {items ? <ConnectionTable items={items} /> : <p className="muted">Loading…</p>}
    </>
  )
}

export default function Discovery() {
  const [params, setParams] = useSearchParams()
  const view = (params.get('view') ?? 'pending') as (typeof VIEWS)[number][0]
  const source = params.get('source') ?? ''
  const [items, setItems] = useState<Rec[] | null>(null)
  const [summary, setSummary] = useState<Record<string, number>>({})
  const [error, setError] = useState<string | null>(null)
  const load = useCallback(() => {
    get<Record<string, number>>('/api/discovery/summary').then(setSummary).catch(() => {})
    if (view === 'sources') return
    setItems(null)
    get<Rec[]>(`/api/discovery/items?view=${view}${source ? `&source=${encodeURIComponent(source)}` : ''}`).then(setItems).catch((e) => setError(e.message))
  }, [view, source])
  useEffect(load, [load])

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Discovery</h1>
          <p className="muted">Items found by discovery connections. Nothing reaches the register until it is approved, and values people set are never overwritten without review.</p>
        </div>
        <div className="head-actions">
          <Link className="btn" to="/discovery/setup">Set-up guide</Link>
          <Link className="btn primary" to="/discovery/connections">＋ Connect a source</Link>
        </div>
      </div>
      <SetupCard />
      <div className="tabs">
        {VIEWS.map(([k, l]) => (
          <button key={k} className={view === k ? 'on' : ''} onClick={() => setParams(source && k !== 'sources' ? { view: k, source } : { view: k })}>
            {l}{k !== 'sources' && summary[k] ? <span className="count">{summary[k]}</span> : null}
          </button>
        ))}
      </div>
      {source && view !== 'sources' && (
        <div className="chip-row">
          <span className="chip on">From {source}</span>
          <button className="btn small" onClick={() => setParams({ view })}>Show every source</button>
        </div>
      )}
      <ErrorNote error={error} />
      {view === 'sources' ? <Sources /> : !items ? <p className="muted">Loading…</p> :
        view === 'pending' ? <Pending items={items} reload={load} /> :
        view === 'conflicts' ? <Changes items={items} reload={load} /> :
        <SimpleList items={items} view={view as 'missing' | 'rejected'} reload={load} />}
    </div>
  )
}
