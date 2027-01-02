import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react'
import { del, download, get, post, put } from '../../api'
import { timeAgo } from '../../context'
import { ErrorNote, Modal } from '../../components/ui'
import AlertSources from './AlertSources'

interface EventType { type: string; group: string; help: string }
interface KindField { key: string; label: string; type: 'text' | 'url' | 'secret' | 'select' | 'textarea'; required?: boolean; default?: string; options?: string[]; help?: string; showIf?: string }
export interface Kind { name: string; label: string; group: string; help: string; urlLabel?: string; urlHelp?: string; fixedUrl?: string; fields: KindField[]; events?: string[]; tickets?: boolean; sync?: boolean }
interface Hook {
  id: string
  name: string
  kind: string
  settings?: Record<string, string>
  secretsSet?: string[]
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
  lastPull?: { at: string; ok: boolean; error?: string; received?: number; new?: number; updated?: number; conflicts?: number; missing?: number }
  source?: string
}
interface Delivery { id: string; event: string; status: string; attempts: number; lastCode?: number; lastError?: string; createdAt: string; deliveredAt?: string; nextAt?: string; payload: any }
interface Org { id: string; name: string; level?: string }

type Editing = typeof blank & { id?: string; kind: string; settings: Record<string, string>; secrets: Record<string, string>; secretsSet?: string[] }
const blank = { name: '', url: '', events: ['finding.opened', 'finding.resolved'], minSeverity: 'medium', branch: '', detail: 'full', format: 'taisclann', enabled: true }

// takes says whether a kind of integration takes an event type.
const takes = (k: Kind | undefined, ev: string) => !k?.events?.length || k.events.some((p) => ev === p || ev.startsWith(p))

// shown says whether a field applies, given the other settings.
function shown(k: Kind, f: KindField, settings: Record<string, string>) {
  if (!f.showIf) return true
  const [key, want] = f.showIf.split('=')
  const got = settings[key] || k.fields.find((g) => g.key === key)?.default || ''
  return want.split('|').includes(got)
}

export default function Integrations() {
  const [hooks, setHooks] = useState<Hook[]>([])
  const [events, setEvents] = useState<EventType[]>([])
  const [kinds, setKinds] = useState<Kind[]>([])
  const [choosing, setChoosing] = useState(false)
  const [allowHttp, setAllowHttp] = useState(false)
  const [orgs, setOrgs] = useState<Org[]>([])
  const [error, setError] = useState<string | null>(null)
  const [editing, setEditing] = useState<Editing | null>(null)
  const [secret, setSecret] = useState<{ name: string; secret: string } | null>(null)
  const [log, setLog] = useState<{ hook: Hook; items: Delivery[] } | null>(null)
  const [testResult, setTestResult] = useState<Record<string, string>>({})
  const [open, setOpen] = useState<string | null>(null)

  const load = useCallback(() => {
    get<{ webhooks: Hook[]; events: EventType[]; kinds: Kind[]; allowHttp: boolean }>('/api/webhooks')
      .then((r) => { setHooks(r.webhooks); setEvents(r.events); setKinds(r.kinds ?? []); setAllowHttp(r.allowHttp) })
      .catch((e) => setError(e.message))
  }, [])
  useEffect(() => {
    load()
    get<{ nodes: Org[] }>('/api/organisation/tree').then((r) => setOrgs(r.nodes)).catch(() => {})
  }, [load])

  const kind = kinds.find((k) => k.name === (editing?.kind ?? 'webhook'))
  const kindOf = (h: Hook) => kinds.find((k) => k.name === (h.kind || 'webhook'))
  const groups = useMemo(() => {
    const m = new Map<string, EventType[]>()
    for (const e of events) {
      if (!takes(kind, e.type)) continue
      if (!m.has(e.group)) m.set(e.group, [])
      m.get(e.group)!.push(e)
    }
    return [...m.entries()]
  }, [events, kind])

  const start = (k: Kind) => {
    setChoosing(false)
    const settings: Record<string, string> = {}
    for (const f of k.fields) if (f.default && f.type !== 'secret') settings[f.key] = f.default
    const evs = k.tickets ? ['finding.opened', 'finding.changed', 'finding.resolved'] : k.sync ? ['record.created', 'record.updated'] : blank.events
    setEditing({ ...blank, name: k.name === 'webhook' ? '' : k.label, url: k.fixedUrl ?? '', kind: k.name, settings, secrets: {}, events: evs })
  }
  const edit = (h: Hook) => setEditing({ ...blank, ...h, kind: h.kind || 'webhook', settings: { ...(h.settings ?? {}) }, secrets: {} })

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
      const r = await post<{ ok: boolean; status?: number; error?: string; message?: string }>(`/api/webhooks/${h.id}/test`)
      setTestResult((t) => ({ ...t, [h.id]: r.ok ? (r.message ?? `Delivered (${r.status})`) : `Failed: ${r.error}` }))
      load()
    } catch (err: any) {
      setTestResult((t) => ({ ...t, [h.id]: `Failed: ${err.message}` }))
    }
  }
  const pull = async (h: Hook) => {
    setTestResult((t) => ({ ...t, [h.id]: 'Reading…' }))
    try {
      const r = await post<{ received: number; new: number; updated: number; conflicts: number }>(`/api/webhooks/${h.id}/pull`)
      setTestResult((t) => ({ ...t, [h.id]: `Read ${r.received}: ${r.new} new to review, ${r.updated} updated, ${r.conflicts} changes to review` }))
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
    const r = await put<Hook>(`/api/webhooks/${h.id}?rotateSecret=true`, { ...h, secrets: {} })
    if (r.secret) setSecret({ name: h.name, secret: r.secret })
    load()
  }
  const remove = async (h: Hook) => {
    if (!confirm(`Delete ${h.name}? Deliveries waiting to be sent are dropped${kindOf(h)?.tickets ? ', and its tickets are no longer kept in step' : ''}.`)) return
    await del(`/api/webhooks/${h.id}`)
    load()
  }
  const setEnabled = async (h: Hook, enabled: boolean) => {
    await put(`/api/webhooks/${h.id}`, { ...h, secrets: {}, enabled })
    load()
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Integrations</h1>
          <p className="muted">
            Taisclann tells other systems when something happens: chat channels, on-call, security tools and ticketing, or any address by webhook.
            Each event carries what depends on the record. Alerts from other systems come back in as findings, below.
          </p>
        </div>
        <div className="head-actions">
          <button className="btn" onClick={() => download('/api/export/splunk-assets.csv')}>Splunk asset lookup</button>
          <button className="btn primary" onClick={() => setChoosing(true)}>Add an integration</button>
        </div>
      </div>
      <ErrorNote error={error} />

      {hooks.length === 0 ? (
        <section className="card"><p className="muted">No integrations yet.</p></section>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Name</th><th>Sends to</th><th>Events</th><th>Last delivery</th><th>On</th><th /></tr></thead>
            <tbody>
              {hooks.map((h) => (
                <tr key={h.id}>
                  <td><strong>{h.name}</strong><div className="muted small">{kindOf(h)?.label ?? h.kind}</div>{h.kind === 'webhook' && h.format === 'cloudevents' && <div className="muted small">CloudEvents</div>}{h.detail === 'minimal' && <div className="muted small">IDs and links only</div>}</td>
                  <td className="small break">{h.url}</td>
                  <td className="small">{h.events.join(', ')}{h.minSeverity !== 'info' && <div className="muted">findings at {h.minSeverity} or above</div>}{h.branch && <div className="muted">reaching {orgs.find((o) => o.id === h.branch)?.name ?? 'one branch'}</div>}</td>
                  <td className="small">{h.lastDelivery ? <>{h.lastStatus} {timeAgo(h.lastDelivery)}</> : <span className="muted">None yet</span>}
                    {h.lastPull && <div className={h.lastPull.ok ? 'muted' : 'bad-text'}>{h.lastPull.ok ? `read ${h.lastPull.received} ${timeAgo(h.lastPull.at)}` : `reading failed ${timeAgo(h.lastPull.at)}: ${h.lastPull.error}`}</div>}
                    {testResult[h.id] && <div>{testResult[h.id]}</div>}</td>
                  <td><input type="checkbox" checked={h.enabled} onChange={(e) => setEnabled(h, e.target.checked)} aria-label={`${h.name} on`} /></td>
                  <td className="nowrap">
                    <button className="btn small" onClick={() => setOpen(open === h.id ? null : h.id)} aria-expanded={open === h.id}>Actions</button>
                    {open === h.id && (
                      <div className="menu-row">
                        <button className="btn small" onClick={() => test(h)}>{kindOf(h)?.tickets || kindOf(h)?.sync ? 'Check sign-in' : 'Send test'}</button>
                        {kindOf(h)?.sync && <button className="btn small" onClick={() => pull(h)}>Read now</button>}
                        {h.source && <a className="btn small" href={`/discovery?source=${encodeURIComponent(h.source)}`}>In discovery</a>}
                        <button className="btn small" onClick={() => showLog(h)}>Deliveries</button>
                        <button className="btn small" onClick={() => edit(h)}>Edit</button>
                        {(h.kind || 'webhook') === 'webhook' && <button className="btn small" onClick={() => rotate(h)}>New secret</button>}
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

      <AlertSources />

      <details className="card">
        <summary><strong>Checking a webhook delivery came from Taisclann</strong></summary>
        <p className="small">
          Each request has a <code>Taisclann-Signature</code> header, <code>t=&lt;time&gt;,v1=&lt;signature&gt;</code>: an HMAC-SHA256 of the time, a full stop
          and the raw body, as hex, with the webhook&apos;s secret. Compare it in constant time and refuse a time more than five minutes old.
          <code> Taisclann-Event</code> names the event and <code>Taisclann-Delivery</code> is unique to each delivery. Answer with a 2xx status within 15 seconds;
          anything else is tried again after 1, 5 and 30 minutes, 2 hours and 6 hours. This applies to every kind of integration.
        </p>
      </details>

      {choosing && (
        <Modal title="Add an integration" onClose={() => setChoosing(false)} wide>
          {[...new Set(kinds.map((k) => k.group))].map((g) => (
            <div key={g} className="kind-group">
              <h3>{g}</h3>
              <div className="kind-grid">
                {kinds.filter((k) => k.group === g).map((k) => (
                  <button key={k.name} className="kind-card" onClick={() => start(k)}>
                    <strong>{k.label}</strong>
                    <span className="muted small">{k.help}</span>
                  </button>
                ))}
              </div>
            </div>
          ))}
        </Modal>
      )}

      {editing && (
        <Modal title={editing.id ? `Edit ${editing.name}` : `Add ${kind?.label ?? 'a webhook'}`} onClose={() => setEditing(null)} wide>
          <form className="form-col" onSubmit={save}>
            {kind && kind.name !== 'webhook' && <p className="muted small">{kind.help}</p>}
            <label>Name<input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} required /></label>
            {!kind?.fixedUrl && (
              <label>{kind?.urlLabel ?? 'Address'}
                <input type="url" value={editing.url} onChange={(e) => setEditing({ ...editing, url: e.target.value })} placeholder={kind?.name === 'webhook' || !kind ? 'https://n8n.example.org/webhook/taisclann' : 'https://'} required />
                <span className="muted small">{kind?.urlHelp ? `${kind.urlHelp.replace(/\.?$/, '.')} ` : ''}{allowHttp ? 'https:// or http:// (http is allowed on this server, for test systems).' : 'https:// only.'}</span>
              </label>
            )}
            {kind && kind.fields.filter((f) => shown(kind, f, editing.settings)).map((f) => (
              <label key={f.key}><span>{f.label}{!f.required && f.type !== 'select' && !f.showIf && !f.default && <span className="muted small"> (optional)</span>}</span>
                {f.type === 'select' ? (
                  <select value={editing.settings[f.key] ?? f.default ?? ''} onChange={(e) => setEditing({ ...editing, settings: { ...editing.settings, [f.key]: e.target.value } })}>
                    {f.options!.map((o) => <option key={o}>{o}</option>)}
                  </select>
                ) : f.type === 'textarea' ? (
                  <textarea rows={5} className="mono" value={editing.settings[f.key] ?? ''} required={f.required}
                    onChange={(e) => setEditing({ ...editing, settings: { ...editing.settings, [f.key]: e.target.value } })} />
                ) : f.type === 'secret' ? (
                  <input type="password" autoComplete="new-password" value={editing.secrets[f.key] ?? ''}
                    placeholder={editing.secretsSet?.includes(f.key) ? 'Kept; type to replace' : ''}
                    onChange={(e) => setEditing({ ...editing, secrets: { ...editing.secrets, [f.key]: e.target.value } })}
                    required={f.required && !editing.secretsSet?.includes(f.key)} />
                ) : (
                  <input type={f.type === 'url' ? 'url' : 'text'} value={editing.settings[f.key] ?? ''} required={f.required}
                    onChange={(e) => setEditing({ ...editing, settings: { ...editing.settings, [f.key]: e.target.value } })} />
                )}
                {f.help && <span className="muted small">{f.help}</span>}
              </label>
            ))}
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
            {(kind?.name ?? 'webhook') === 'webhook' && <div className="row">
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
            </div>}
            <div className="modal-foot">
              <button type="button" className="btn" onClick={() => setEditing(null)}>Cancel</button>
              <button className="btn primary">{editing.id ? 'Save' : 'Add'}</button>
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
