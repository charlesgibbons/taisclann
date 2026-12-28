import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react'
import { del, get, post, put } from '../../api'
import { timeAgo } from '../../context'
import { ErrorNote, Modal } from '../../components/ui'

interface EventType { type: string; group: string; help: string }
interface Hook {
  id: string
  name: string
  url: string
  enabled: boolean
  events: string[]
  minSeverity: string
  branch: string
  detail: 'full' | 'minimal'
  format: 'taisclann' | 'cloudevents'
  secretHint: string
  lastDelivery?: string
  lastStatus?: string
  secret?: string
}
interface Delivery { id: string; event: string; status: string; attempts: number; lastCode?: number; lastError?: string; createdAt: string; deliveredAt?: string; nextAt?: string; payload: any }
interface Org { id: string; name: string; level?: string }

const blank = { name: '', url: '', events: ['finding.opened', 'finding.resolved'], minSeverity: 'medium', branch: '', detail: 'full', format: 'taisclann', enabled: true }

export default function Webhooks() {
  const [hooks, setHooks] = useState<Hook[]>([])
  const [events, setEvents] = useState<EventType[]>([])
  const [allowHttp, setAllowHttp] = useState(false)
  const [orgs, setOrgs] = useState<Org[]>([])
  const [error, setError] = useState<string | null>(null)
  const [editing, setEditing] = useState<(typeof blank & { id?: string }) | null>(null)
  const [secret, setSecret] = useState<{ name: string; secret: string } | null>(null)
  const [log, setLog] = useState<{ hook: Hook; items: Delivery[] } | null>(null)
  const [testResult, setTestResult] = useState<Record<string, string>>({})
  const [open, setOpen] = useState<string | null>(null)

  const load = useCallback(() => {
    get<{ webhooks: Hook[]; events: EventType[]; allowHttp: boolean }>('/api/webhooks')
      .then((r) => { setHooks(r.webhooks); setEvents(r.events); setAllowHttp(r.allowHttp) })
      .catch((e) => setError(e.message))
  }, [])
  useEffect(() => {
    load()
    get<{ nodes: Org[] }>('/api/organisation/tree').then((r) => setOrgs(r.nodes)).catch(() => {})
  }, [load])

  const groups = useMemo(() => {
    const m = new Map<string, EventType[]>()
    for (const e of events) {
      if (!m.has(e.group)) m.set(e.group, [])
      m.get(e.group)!.push(e)
    }
    return [...m.entries()]
  }, [events])

  const save = async (e: FormEvent) => {
    e.preventDefault()
    if (!editing) return
    setError(null)
    try {
      if (editing.id) {
        await put(`/api/webhooks/${editing.id}`, editing)
      } else {
        const h = await post<Hook>('/api/webhooks', editing)
        if (h.secret) setSecret({ name: h.name, secret: h.secret })
      }
      setEditing(null)
      load()
    } catch (err: any) {
      setError(err.message)
    }
  }
  const toggle = (ev: string) => {
    if (!editing) return
    const has = editing.events.includes(ev)
    setEditing({ ...editing, events: has ? editing.events.filter((x) => x !== ev) : [...editing.events, ev] })
  }
  const test = async (h: Hook) => {
    setTestResult((t) => ({ ...t, [h.id]: 'Sending…' }))
    try {
      const r = await post<{ ok: boolean; status: number; error?: string }>(`/api/webhooks/${h.id}/test`)
      setTestResult((t) => ({ ...t, [h.id]: r.ok ? `Delivered (${r.status})` : `Failed: ${r.error}` }))
      load()
    } catch (err: any) {
      setTestResult((t) => ({ ...t, [h.id]: `Failed: ${err.message}` }))
    }
  }
  const showLog = async (h: Hook) => {
    try {
      setLog({ hook: h, items: await get<Delivery[]>(`/api/webhooks/${h.id}/deliveries`) })
    } catch (err: any) {
      setError(err.message)
    }
  }
  const resend = async (h: Hook, d: Delivery) => {
    await post(`/api/webhooks/${h.id}/deliveries/${d.id}/resend`)
    setTimeout(() => showLog(h), 1500)
  }
  const rotate = async (h: Hook) => {
    if (!confirm(`Make a new signing secret for ${h.name}? The receiver must be given it, or it will reject deliveries.`)) return
    const r = await put<Hook>(`/api/webhooks/${h.id}?rotateSecret=true`, h)
    if (r.secret) setSecret({ name: h.name, secret: r.secret })
    load()
  }
  const remove = async (h: Hook) => {
    if (!confirm(`Delete the webhook ${h.name}? Deliveries waiting to be sent are dropped.`)) return
    await del(`/api/webhooks/${h.id}`)
    load()
  }
  const setEnabled = async (h: Hook, enabled: boolean) => {
    await put(`/api/webhooks/${h.id}`, { ...h, enabled })
    load()
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Webhooks</h1>
          <p className="muted">
            Taisclann calls these addresses when something happens, so n8n, Power Automate, Teams, ticketing or security tools can act at once.
            Each event carries what depends on the record, and each delivery is signed with the webhook&apos;s own secret.
          </p>
        </div>
        <div className="head-actions"><button className="btn primary" onClick={() => setEditing({ ...blank })}>Add a webhook</button></div>
      </div>
      <ErrorNote error={error} />

      {hooks.length === 0 ? (
        <section className="card"><p className="muted">No webhooks yet.</p></section>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Name</th><th>Address</th><th>Events</th><th>Last delivery</th><th>On</th><th /></tr></thead>
            <tbody>
              {hooks.map((h) => (
                <tr key={h.id}>
                  <td><strong>{h.name}</strong>{h.format === 'cloudevents' && <div className="muted small">CloudEvents</div>}{h.detail === 'minimal' && <div className="muted small">IDs and links only</div>}</td>
                  <td className="small break">{h.url}</td>
                  <td className="small">{h.events.join(', ')}{h.minSeverity !== 'info' && <div className="muted">findings at {h.minSeverity} or above</div>}{h.branch && <div className="muted">reaching {orgs.find((o) => o.id === h.branch)?.name ?? 'one branch'}</div>}</td>
                  <td className="small">{h.lastDelivery ? <>{h.lastStatus} {timeAgo(h.lastDelivery)}</> : <span className="muted">None yet</span>}{testResult[h.id] && <div>{testResult[h.id]}</div>}</td>
                  <td><input type="checkbox" checked={h.enabled} onChange={(e) => setEnabled(h, e.target.checked)} aria-label={`${h.name} on`} /></td>
                  <td className="nowrap">
                    <button className="btn small" onClick={() => setOpen(open === h.id ? null : h.id)} aria-expanded={open === h.id}>Actions</button>
                    {open === h.id && (
                      <div className="menu-row">
                        <button className="btn small" onClick={() => test(h)}>Send test</button>
                        <button className="btn small" onClick={() => showLog(h)}>Deliveries</button>
                        <button className="btn small" onClick={() => setEditing({ ...blank, ...h })}>Edit</button>
                        <button className="btn small" onClick={() => rotate(h)}>New secret</button>
                        <button className="btn small danger" onClick={() => remove(h)}>Delete</button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <section className="card">
        <h2>Checking a delivery came from Taisclann</h2>
        <p className="small">
          Each request has a <code>Taisclann-Signature</code> header, <code>t=&lt;time&gt;,v1=&lt;signature&gt;</code>: an HMAC-SHA256 of the time, a full stop
          and the raw body, as hex, with the webhook&apos;s secret. Compare it in constant time and refuse a time more than five minutes old.
          <code> Taisclann-Event</code> names the event and <code>Taisclann-Delivery</code> is unique to each delivery. Answer with a 2xx status within 15 seconds;
          anything else is tried again after 1, 5 and 30 minutes, 2 hours and 6 hours.
        </p>
      </section>

      {editing && (
        <Modal title={editing.id ? `Edit ${editing.name}` : 'Add a webhook'} onClose={() => setEditing(null)} wide>
          <form className="form-col" onSubmit={save}>
            <label>Name<input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} required /></label>
            <label>Address
              <input type="url" value={editing.url} onChange={(e) => setEditing({ ...editing, url: e.target.value })} placeholder="https://n8n.example.org/webhook/taisclann" required />
              <span className="muted small">{allowHttp ? 'https:// or http:// (http is allowed on this server, for test systems).' : 'https:// only.'}</span>
            </label>
            <fieldset>
              <legend>Events</legend>
              {groups.map(([g, list]) => (
                <div key={g} className="event-group">
                  <strong className="small">{g}</strong>
                  {list.map((ev) => (
                    <label key={ev.type} className="check small">
                      <input type="checkbox" checked={editing.events.includes(ev.type)} onChange={() => toggle(ev.type)} />
                      <code>{ev.type}</code> <span className="muted">{ev.help}</span>
                    </label>
                  ))}
                </div>
              ))}
            </fieldset>
            <div className="row">
              <label>Findings at or above
                <select value={editing.minSeverity} onChange={(e) => setEditing({ ...editing, minSeverity: e.target.value })}>
                  {['info', 'low', 'medium', 'high'].map((s) => <option key={s}>{s}</option>)}
                </select>
              </label>
              <label>Only what reaches
                <select value={editing.branch} onChange={(e) => setEditing({ ...editing, branch: e.target.value })}>
                  <option value="">Any part of the organisation</option>
                  {orgs.slice().sort((a, b) => a.name.localeCompare(b.name)).map((o) => <option key={o.id} value={o.id}>{o.name}{o.level ? ` (${o.level})` : ''}</option>)}
                </select>
              </label>
            </div>
            <div className="row">
              <label>Detail
                <select value={editing.detail} onChange={(e) => setEditing({ ...editing, detail: e.target.value as any })}>
                  <option value="full">Full: names, owners and what depends on it</option>
                  <option value="minimal">IDs and links only, for receivers outside your network</option>
                </select>
              </label>
              <label>Format
                <select value={editing.format} onChange={(e) => setEditing({ ...editing, format: e.target.value as any })}>
                  <option value="taisclann">Taisclann JSON</option>
                  <option value="cloudevents">CloudEvents 1.0</option>
                </select>
              </label>
            </div>
            <div className="modal-foot">
              <button type="button" className="btn" onClick={() => setEditing(null)}>Cancel</button>
              <button className="btn primary">{editing.id ? 'Save' : 'Add webhook'}</button>
            </div>
          </form>
        </Modal>
      )}

      {secret && (
        <Modal title={`Signing secret for ${secret.name}`} onClose={() => setSecret(null)}>
          <p>Give this to the receiver so it can check each delivery. It is shown only now.</p>
          <pre className="code" style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{secret.secret}</pre>
          <div className="modal-foot">
            <button className="btn" onClick={() => navigator.clipboard?.writeText(secret.secret)}>Copy</button>
            <button className="btn primary" onClick={() => setSecret(null)}>Done</button>
          </div>
        </Modal>
      )}

      {log && (
        <Modal title={`Deliveries: ${log.hook.name}`} onClose={() => setLog(null)} wide>
          {log.items.length === 0 ? <p className="muted">Nothing sent yet.</p> : (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Event</th><th>When</th><th>Status</th><th>Answer</th><th /></tr></thead>
                <tbody>
                  {log.items.map((d) => (
                    <tr key={d.id}>
                      <td><code>{d.event}</code></td>
                      <td className="small">{timeAgo(d.createdAt)}</td>
                      <td>{d.status}{d.status === 'pending' && d.attempts > 0 && <div className="muted small">tried {d.attempts} times; next {timeAgo(d.nextAt!)}</div>}</td>
                      <td className="small">{d.lastCode ? d.lastCode : ''} {d.lastError}</td>
                      <td>{d.status !== 'delivered' && <button className="btn small" onClick={() => resend(log.hook, d)}>Send again</button>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Modal>
      )}
    </div>
  )
}
