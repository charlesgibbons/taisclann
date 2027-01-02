import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { get, post } from '../api'
import { timeAgo, useApp } from '../context'
import { ErrorNote } from './ui'

interface Src { id: string; source: string; key: string; name: string; lastSeenAt?: string; fieldsSet: string[]; data: Record<string, any> }

// SourcesPanel lists the discovered records merged into a fact sheet, with
// the fields each set, and splits off one merged in error (quality.go).
export default function SourcesPanel({ type, id, onChanged }: { type: string; id: string; onChanged: () => void }) {
  const { can, typeOf } = useApp()
  const nav = useNavigate()
  const [list, setList] = useState<Src[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const load = useCallback(() => { get<Src[]>(`/api/fs/${type}/${id}/sources`).then(setList).catch((e) => setError(e.message)) }, [type, id])
  useEffect(load, [load])
  const label = (k: string) => typeOf(type)?.fields.find((f) => f.key === k)?.label ?? k
  async function split(s: Src, action: 'new' | 'pending') {
    const what = action === 'new' ? 'make it a fact sheet of its own' : 'put it back in the review queue'
    if (!confirm(`Split ${s.source}'s record "${s.name}" off this fact sheet and ${what}? Fields it set stay here until another source or a person sets them.`)) return
    try {
      const r = await post<{ factSheetId?: string }>(`/api/discovery/items/${s.id}/split`, { action })
      onChanged()
      if (r.factSheetId) nav(`/fs/${type}/${r.factSheetId}`)
      else load()
    } catch (e: any) { setError(e.message) }
  }
  if (!list) return error ? <ErrorNote error={error} /> : <p className="muted">Loading…</p>
  return (
    <section className="card">
      <h2>Sources</h2>
      <p className="muted">The discovered records merged into this fact sheet. If two different things were merged by mistake, split one off.</p>
      <ErrorNote error={error} />
      {list.length === 0 ? <p className="muted">No discovery source keeps this fact sheet up to date.</p> : (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Source</th><th>Its record</th><th>Fields it set</th><th>Last seen</th><th /></tr></thead>
            <tbody>
              {list.map((s) => (
                <tr key={s.id}>
                  <td><span className="src-chip">{s.source}</span></td>
                  <td>{s.name}<div className="muted small">{s.key}</div></td>
                  <td className="small">{s.fieldsSet.length ? s.fieldsSet.map(label).join(', ') : <span className="muted">none</span>}</td>
                  <td className="small muted">{s.lastSeenAt ? timeAgo(s.lastSeenAt) : ''}</td>
                  <td className="nowrap">
                    {can('ingest:review') && list.length > 1 && <button className="btn small" onClick={() => split(s, 'new')}>Split off</button>}
                    {can('ingest:review') && <button className="btn small ghost" onClick={() => split(s, 'pending')}>Back to review</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
