import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { get, post, type Doc, type FactSheetType } from '../api'
import { completeness, display, timeAgo, useApp } from '../context'
import { Completeness, Empty, ErrorNote, FieldGrid, Modal, compact } from '../components/ui'

const PAGE = 50

export function NewFactSheet({ type, initial, onClose, onCreated }: { type: FactSheetType; initial?: Record<string, any>; onClose: () => void; onCreated: (d: Doc) => void }) {
  const [data, setData] = useState<Record<string, any>>(initial ?? {})
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  async function save(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    try {
      const d = await post<Doc>(`/api/fs/${type.key}`, { data: compact(data) })
      onCreated(d)
    } catch (err: any) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Modal title={`New ${type.label.toLowerCase()}`} onClose={onClose} wide>
      <form onSubmit={save}>
        {type.description && <p className="muted">{type.description}</p>}
        <ErrorNote error={error} />
        <FieldGrid type={type} data={data} onChange={setData} />
        <div className="modal-foot">
          <span className="muted small">Only a name is required. Add other attributes now or later.</span>
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button className="btn primary" disabled={busy || !data.name}>Create</button>
        </div>
      </form>
    </Modal>
  )
}

export default function Inventory() {
  const { type: typeKey = 'application' } = useParams()
  const { typeOf, can } = useApp()
  const type = typeOf(typeKey)
  const nav = useNavigate()
  const [q, setQ] = useState('')
  const [filters, setFilters] = useState<Record<string, string>>({})
  const [sort, setSort] = useState('name')
  const [page, setPage] = useState(0)
  const [items, setItems] = useState<Doc[]>([])
  const [total, setTotal] = useState(0)
  const [error, setError] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    setFilters({})
    setQ('')
    setPage(0)
    setSort('name')
  }, [typeKey])

  const facetFields = useMemo(() => (type?.fields ?? []).filter((f) => f.type === 'select').slice(0, 4), [type])
  const columns = useMemo(
    () => (type?.fields ?? []).filter((f) => f.key !== 'name' && f.recommended && f.type !== 'textarea').slice(0, 4),
    [type],
  )

  useEffect(() => {
    if (!type) return
    const params = new URLSearchParams({ limit: String(PAGE), offset: String(page * PAGE), sort })
    if (q.trim()) params.set('q', q.trim())
    for (const [k, v] of Object.entries(filters)) if (v) params.set('f.' + k, v)
    setLoading(true)
    const t = setTimeout(() => {
      get<{ items: Doc[]; total: number }>(`/api/fs/${type.key}?${params}`)
        .then((r) => {
          setItems(r.items)
          setTotal(r.total)
          setError(null)
        })
        .catch((e) => setError(e.message))
        .finally(() => setLoading(false))
    }, 150)
    return () => clearTimeout(t)
  }, [type, q, filters, sort, page])

  if (!type) return <Empty title="Unknown fact sheet type" />

  const sortBy = (k: string) => setSort(sort === k ? '-' + k : k)
  const arrow = (k: string) => (sort === k ? ' ▲' : sort === '-' + k ? ' ▼' : '')

  return (
    <div>
      <div className="page-head">
        <div>
          <h1><i className="dot big" style={{ background: type.colour }} /> {type.plural}</h1>
          <p className="muted">{type.description ?? ''} {total} in the repository.</p>
        </div>
        {can('inventory:write') && <button className="btn primary" onClick={() => setCreating(true)}>＋ New {type.label.toLowerCase()}</button>}
      </div>
      <div className="filters">
        <input className="grow" placeholder={`Filter ${type.plural.toLowerCase()}…`} value={q} onChange={(e) => { setQ(e.target.value); setPage(0) }} />
        {facetFields.map((f) => (
          <select key={f.key} value={filters[f.key] ?? ''} onChange={(e) => { setFilters({ ...filters, [f.key]: e.target.value }); setPage(0) }} aria-label={f.label}>
            <option value="">{f.label}: any</option>
            {(f.options ?? []).map((o) => <option key={o}>{o}</option>)}
          </select>
        ))}
      </div>
      <ErrorNote error={error} />
      {!loading && items.length === 0 ? (
        <Empty title={`No ${type.plural.toLowerCase()} ${q || Object.values(filters).some(Boolean) ? 'match' : 'yet'}`}>
          {can('inventory:write') && <button className="btn primary" onClick={() => setCreating(true)}>Add the first one</button>}
        </Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th onClick={() => sortBy('name')} className="sortable">Name{arrow('name')}</th>
                <th>Completeness</th>
                {columns.map((c) => <th key={c.key} onClick={() => sortBy(c.key)} className="sortable">{c.label}{arrow(c.key)}</th>)}
                <th>Updated</th>
              </tr>
            </thead>
            <tbody>
              {items.map((d) => (
                <tr key={d.id} onClick={() => nav(`/fs/${type.key}/${d.id}`)} className="clickable">
                  <td><Link to={`/fs/${type.key}/${d.id}`} onClick={(e) => e.stopPropagation()}>{d.data.name}</Link></td>
                  <td><Completeness value={completeness(type, d.data)} /></td>
                  {columns.map((c) => <td key={c.key}>{display(d.data[c.key])}</td>)}
                  <td className="muted nowrap">{timeAgo(d.updatedAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {total > PAGE && (
        <div className="pager">
          <button className="btn small" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
          <span>{page * PAGE + 1}–{Math.min(total, (page + 1) * PAGE)} of {total}</span>
          <button className="btn small" disabled={(page + 1) * PAGE >= total} onClick={() => setPage(page + 1)}>Next</button>
        </div>
      )}
      {creating && <NewFactSheet type={type} onClose={() => setCreating(false)} onCreated={(d) => nav(`/fs/${type.key}/${d.id}`)} />}
    </div>
  )
}
