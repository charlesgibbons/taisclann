import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { del, get, post, put } from '../../api'
import { timeAgo } from '../../context'
import { ErrorNote, Modal } from '../../components/ui'

interface Source { id: string; name: string; kind: 'splunk' | 'generic'; severity: string; expiresHours: number; matchFields: string; enabled: boolean; address: string; lastAt?: string; received?: number }
interface Alert { id: string; sourceName: string; title: string; severity: string; status: string; lastAt: string; record?: { type: string; id: string; name: string }; link?: string; count?: number }

const blank = { name: '', kind: 'splunk' as Source['kind'], severity: 'medium', expiresHours: 72, matchFields: '', enabled: true }

// AlertSources: alerts from Splunk, Sentinel or monitoring come in as
// findings on the record they name.
export default function AlertSources() {
  const [sources, setSources] = useState<Source[]>([])
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [editing, setEditing] = useState<(typeof blank & { id?: string }) | null>(null)
  const [address, setAddress] = useState<{ name: string; address: string; kind: string } | null>(null)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(() => {
    get<Source[]>('/api/alert-sources').then(setSources).catch((e) => setError(e.message))
    get<Alert[]>('/api/alerts').then(setAlerts).catch(() => {})
  }, [])
  useEffect(load, [load])

  const save = async (e: FormEvent) => {
    e.preventDefault()
    if (!editing) return
    setError(null)
    try {
      const s = editing.id ? await put<Source>(`/api/alert-sources/${editing.id}`, editing) : await post<Source>('/api/alert-sources', editing)
      if (!editing.id) setAddress({ name: s.name, address: s.address, kind: s.kind })
      setEditing(null)
      load()
    } catch (err: any) {
      setError(err.message)
    }
  }
  const rotate = async (s: Source) => {
    if (!confirm(`Make a new address for ${s.name}? The old one stops working at once.`)) return
    const r = await put<Source>(`/api/alert-sources/${s.id}?rotate=true`, s)
    setAddress({ name: s.name, address: r.address, kind: s.kind })
    load()
  }
  const remove = async (s: Source) => {
    if (!confirm(`Delete the alert source ${s.name}? Its address stops working.`)) return
    await del(`/api/alert-sources/${s.id}`)
    load()
  }
  const resolve = async (a: Alert) => {
    await post(`/api/alerts/${a.id}/resolve`)
    load()
  }
  const open = alerts.filter((a) => a.status === 'open')

  return (
    <section className="card">
      <div className="card-head">
        <h2>Alerts in</h2>
        <button className="btn small" onClick={() => setEditing({ ...blank })}>Add an alert source</button>
      </div>
      <p className="muted small">
        Splunk, Sentinel (by a Logic App) or monitoring can send alerts to an address of their own. An alert naming a server, application or IP address
        becomes a finding on that record, with what depends on it, until it is resolved or expires. With an API token, use <code>POST /api/alerts</code>.
      </p>
      <ErrorNote error={error} />
      {sources.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Source</th><th>Address</th><th>Received</th><th /></tr></thead>
            <tbody>
              {sources.map((s) => (
                <tr key={s.id}>
                  <td><strong>{s.name}</strong><div className="muted small">{s.kind === 'splunk' ? 'Splunk alert action' : 'Any system'}; {s.severity} by default; kept {s.expiresHours} hours</div></td>
                  <td className="small break"><code>{s.address}</code></td>
                  <td className="small">{s.received ? <>{s.received} alerts, last {timeAgo(s.lastAt!)}</> : <span className="muted">None yet</span>}</td>
                  <td className="nowrap">
                    <button className="btn small" onClick={() => setEditing({ ...blank, ...s })}>Edit</button>
                    <button className="btn small" onClick={() => rotate(s)}>New address</button>
                    <button className="btn small danger" onClick={() => remove(s)}>Delete</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {open.length > 0 && (
        <>
          <h3>Open alerts</h3>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Alert</th><th>Record</th><th>Last</th><th /></tr></thead>
              <tbody>
                {open.slice(0, 50).map((a) => (
                  <tr key={a.id}>
                    <td><span className={`sev sev-${a.severity}`}>{a.severity}</span> {a.title}<div className="muted small">{a.sourceName}{a.count && a.count > 1 ? `, ${a.count} times` : ''}{a.link && <> · <a href={a.link} target="_blank" rel="noreferrer">open</a></>}</div></td>
                    <td className="small">{a.record ? <Link to={`/fs/${a.record.type}/${a.record.id}`}>{a.record.name}</Link> : <span className="muted">No record matched</span>}</td>
                    <td className="small">{timeAgo(a.lastAt)}</td>
                    <td><button className="btn small" onClick={() => resolve(a)}>Resolve</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {editing && (
        <Modal title={editing.id ? `Edit ${editing.name}` : 'Add an alert source'} onClose={() => setEditing(null)}>
          <form className="form-col" onSubmit={save}>
            <label>Name<input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} placeholder="Splunk ES" required /></label>
            <label>Sent by
              <select value={editing.kind} onChange={(e) => setEditing({ ...editing, kind: e.target.value as Source['kind'] })}>
                <option value="splunk">Splunk (webhook alert action)</option>
                <option value="generic">Any system (Taisclann alert JSON)</option>
              </select>
            </label>
            <div className="row">
              <label>Severity when none is given
                <select value={editing.severity} onChange={(e) => setEditing({ ...editing, severity: e.target.value })}>
                  {['info', 'low', 'medium', 'high'].map((s) => <option key={s}>{s}</option>)}
                </select>
              </label>
              <label>Kept for (hours)<input type="number" min={1} max={2160} value={editing.expiresHours} onChange={(e) => setEditing({ ...editing, expiresHours: Number(e.target.value) })} /></label>
            </div>
            <label><span>Fields naming the record<span className="muted small"> (optional)</span></span>
              <input value={editing.matchFields} onChange={(e) => setEditing({ ...editing, matchFields: e.target.value })} placeholder={editing.kind === 'splunk' ? 'dest, dest_host, host, nt_host, dest_ip, dvc, src_host, ip' : 'record.id, record.name, record.ip'} />
              <span className="muted small">Tried in order. A short host name or an IP address is enough.</span>
            </label>
            <div className="modal-foot">
              <button type="button" className="btn" onClick={() => setEditing(null)}>Cancel</button>
              <button className="btn primary">{editing.id ? 'Save' : 'Add'}</button>
            </div>
          </form>
        </Modal>
      )}

      {address && (
        <Modal title={`Address for ${address.name}`} onClose={() => setAddress(null)}>
          <p>Send alerts here. The address is its own secret and is shown only now.</p>
          <pre className="code" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{address.address}</pre>
          {address.kind === 'splunk' && <p className="small">In Splunk, add the <strong>Webhook</strong> alert action to a search or correlation search and give it this address.</p>}
          <div className="modal-foot">
            <button className="btn" onClick={() => navigator.clipboard?.writeText(address.address)}>Copy</button>
            <button className="btn primary" onClick={() => setAddress(null)}>Done</button>
          </div>
        </Modal>
      )}
    </section>
  )
}
