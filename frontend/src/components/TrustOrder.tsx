import { useEffect, useState } from 'react'
import { get, put } from '../api'
import { useApp } from '../context'
import { ErrorNote } from './ui'

type Trust = Record<string, Record<string, string[]>>
interface Row { type: string; field: string; order: string }

// TrustOrder: which discovery source wins a field when sources disagree
// (quality.go). Sources not listed still raise differences for review.
export default function TrustOrder() {
  const { types, can } = useApp()
  const [rows, setRows] = useState<Row[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  useEffect(() => {
    get<{ trust: Trust }>('/api/discovery/trust').then((r) => {
      const out: Row[] = []
      for (const [type, fields] of Object.entries(r.trust ?? {})) for (const [field, order] of Object.entries(fields)) out.push({ type, field, order: order.join(', ') })
      setRows(out)
    }).catch((e) => setError(e.message))
  }, [])
  if (!rows) return error ? <ErrorNote error={error} /> : null
  const set = (i: number, r: Partial<Row>) => { setSaved(false); setRows(rows.map((x, j) => (j === i ? { ...x, ...r } : x))) }
  async function save() {
    const trust: Trust = {}
    for (const r of rows!) {
      const order = r.order.split(',').map((s) => s.trim()).filter(Boolean)
      if (!r.type || !r.field || order.length < 2) continue
      ;(trust[r.type] ??= {})[r.field] = order
    }
    try { await put('/api/discovery/trust', { trust }); setSaved(true); setError(null) } catch (e: any) { setError(e.message) }
  }
  const editable = can('ingest:review')
  return (
    <section className="card">
      <h2>Which source is trusted first</h2>
      <p className="muted">When two sources disagree about a field, the one listed first sets it, and the other's value is not queued for review. Sources not listed for a field still raise a difference for review, and a value a person set is never overwritten without review.</p>
      <ErrorNote error={error} />
      {rows.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Type</th><th>Field</th><th>Sources, trusted first first (names, separated by commas)</th><th /></tr></thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={i}>
                  <td><select value={r.type} disabled={!editable} onChange={(e) => set(i, { type: e.target.value, field: '' })} aria-label="Type">
                    <option value="">Choose…</option>{types.map((t) => <option key={t.key} value={t.key}>{t.label}</option>)}</select></td>
                  <td><select value={r.field} disabled={!editable} onChange={(e) => set(i, { field: e.target.value })} aria-label="Field">
                    <option value="">Choose…</option>{types.find((t) => t.key === r.type)?.fields.map((f) => <option key={f.key} value={f.key}>{f.label}</option>)}</select></td>
                  <td><input value={r.order} disabled={!editable} onChange={(e) => set(i, { order: e.target.value })} placeholder="probe-london, servicenow" aria-label="Sources in order" /></td>
                  <td>{editable && <button className="icon-btn" aria-label="Remove" onClick={() => setRows(rows.filter((_, j) => j !== i))}>×</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editable && (
        <div className="row">
          <button className="btn" onClick={() => setRows([...rows, { type: '', field: '', order: '' }])}>＋ Add a field</button>
          <button className="btn primary" onClick={save}>Save</button>
          {saved && <span className="muted small">Saved. It applies from each source's next run.</span>}
        </div>
      )}
    </section>
  )
}
