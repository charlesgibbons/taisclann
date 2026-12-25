import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { del, get, post, put } from '../../api'
import { timeAgo, useApp } from '../../context'
import { ErrorNote, Modal } from '../../components/ui'

export interface Collector {
  id: string
  name: string
  zone?: string
  status: 'awaiting' | 'online' | 'offline' | 'disabled' | 'joined'
  hostname?: string
  version?: string
  lastSeen?: string
  joinedAt?: string
  keyFingerprint?: string
  sealingKey?: string
  connections: string[]
}

const STATUS: Record<string, [string, string]> = {
  awaiting: ['warn', 'Waiting to join'],
  online: ['good', 'Online'],
  offline: ['bad', 'Offline'],
  disabled: ['', 'Disabled'],
  joined: ['bad', 'Offline'],
}

export function CollectorStatus({ c }: { c: Pick<Collector, 'status'> }) {
  const [cls, label] = STATUS[c.status] ?? ['', c.status]
  return <span className={'status-pill ' + cls}>{label}</span>
}

const COMPOSE = 'docker compose -f docker-compose.yml -f docker-compose.collector.yml'
const commands = (where: 'here' | 'elsewhere', url: string) => where === 'here'
  ? [`${COMPOSE} run --rm collector join https://taisclann:8443`, `${COMPOSE} up -d collector`]
  : [`docker run -it --rm -v taisclann-collector:/data --entrypoint taisclann-collector \\
  taisclann:local join ${url}`,
     `docker run -d --name taisclann-collector --restart unless-stopped \\
  --read-only --cap-drop ALL --security-opt no-new-privileges \\
  -v taisclann-collector:/data --entrypoint taisclann-collector taisclann:local run`]

/** Shows a new join code once, with the commands, and waits for the collector to join. */
export function JoinCode({ collector, code, expiresAt, onJoined }: { collector: Collector; code: string; expiresAt: string; onJoined?: (c: Collector) => void }) {
  const [status, setStatus] = useState(collector.status)
  const [copied, setCopied] = useState('')
  const [where, setWhere] = useState<'here' | 'elsewhere'>('here')
  const [url, setUrl] = useState(window.location.origin)
  const [joinCmd, runCmd] = commands(where, url)
  useEffect(() => {
    if (status === 'online') return
    const t = setInterval(() => {
      get<{ items: Collector[] }>('/api/collectors').then((r) => {
        const c = r.items.find((x) => x.id === collector.id)
        if (c && c.status === 'online') { setStatus('online'); onJoined?.(c) }
      }).catch(() => {})
    }, 2000)
    return () => clearInterval(t)
  }, [status, collector.id, onJoined])
  const copy = (what: string, text: string) => { void navigator.clipboard?.writeText(text); setCopied(what); setTimeout(() => setCopied(''), 1500) }
  return (
    <div className="join-steps">
      <div className="seg" role="radiogroup" aria-label="Where will the collector run?">
        <label className="check"><input type="radio" checked={where === 'here'} onChange={() => setWhere('here')} /> On the Docker host that runs Taisclann (for cloud and SaaS sources)</label>
        <label className="check"><input type="radio" checked={where === 'elsewhere'} onChange={() => setWhere('elsewhere')} /> On another machine, inside the network it needs to reach</label>
      </div>
      {where === 'elsewhere' && (
        <label className="small">Taisclann's address as that machine reaches it
          <input value={url} onChange={(e) => setUrl(e.target.value)} />
        </label>
      )}
      <ol>
        <li>
          {where === 'here' ? 'In your taisclann folder, join it. It asks for the code:' : 'On that machine, with the taisclann image available, join it. It asks for the code:'}
          <pre className="code">{joinCmd}</pre>
          <button className="btn small" onClick={() => copy('cmd', joinCmd)}>{copied === 'cmd' ? 'Copied' : 'Copy command'}</button>
        </li>
        <li>
          Paste this join code when asked. It works once, until {new Date(expiresAt).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}, and is not shown again:
          <div className="token-box"><code>{code}</code><button className="btn small" onClick={() => copy('code', code)}>{copied === 'code' ? 'Copied' : 'Copy'}</button></div>
        </li>
        <li>
          Start it:
          <pre className="code">{runCmd}</pre>
          <button className="btn small" onClick={() => copy('run', runCmd)}>{copied === 'run' ? 'Copied' : 'Copy command'}</button>
        </li>
      </ol>
      <p className={'join-wait ' + (status === 'online' ? 'done' : '')} role="status">
        {status === 'online' ? <>✓ <strong>{collector.name}</strong> has joined and is online.</> : <>Waiting for <strong>{collector.name}</strong> to join…</>}
      </p>
      <p className="muted small">
        The collector makes its own keys and never sends its private keys anywhere. The code carries a fingerprint of Taisclann's certificate,
        so the collector can trust a self-signed certificate without copying files. Collectors only connect out to Taisclann and to their sources.
      </p>
    </div>
  )
}

export function NewCollectorForm({ onCreated }: { onCreated: (c: Collector, code: string, expiresAt: string) => void }) {
  const [name, setName] = useState('')
  const [zone, setZone] = useState('')
  const [error, setError] = useState<string | null>(null)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    try {
      const r = await post<{ collector: Collector; joinCode: string; expiresAt: string }>('/api/collectors', { name, zone })
      onCreated(r.collector, r.joinCode, r.expiresAt)
    } catch (err: any) { setError(err.message) }
  }
  return (
    <form onSubmit={submit} className="form-col">
      <ErrorNote error={error} />
      <label>Name<input value={name} onChange={(e) => setName(e.target.value)} placeholder="london-dc" required autoFocus /></label>
      <label>Network zone<input value={zone} onChange={(e) => setZone(e.target.value)} placeholder="London data centre" /></label>
      <p className="muted small">Add one collector for each network that holds sources: one beside Taisclann for cloud and SaaS sources, one in each data centre or private network.</p>
      <div className="modal-foot"><button className="btn primary" type="submit">Create and get a join code</button></div>
    </form>
  )
}

export default function Collectors() {
  const { can } = useApp()
  const [items, setItems] = useState<Collector[]>([])
  const [error, setError] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)
  const [joining, setJoining] = useState<{ c: Collector; code: string; exp: string } | null>(null)
  const load = useCallback(() => { get<{ items: Collector[] }>('/api/collectors').then((r) => setItems(r.items)).catch((e) => setError(e.message)) }, [])
  useEffect(load, [load])
  useEffect(() => { const t = setInterval(load, 15000); return () => clearInterval(t) }, [load])
  const manage = can('collectors:manage')
  const act = async (fn: () => Promise<any>) => { try { await fn(); load() } catch (e: any) { setError(e.message) } }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Collectors</h1>
          <p className="muted">Collectors run discovery connections inside your networks and send what they find for review. Add one per network zone; connections are then set up in the browser.
            To report what only a server itself can see, its services, ports and software, use <Link to="/agents/probes">probes</Link>.</p>
        </div>
        {manage && <button className="btn primary" onClick={() => setAdding(true)}>＋ Add collector</button>}
      </div>
      <ErrorNote error={error} />
      {items.length === 0 ? <div className="empty"><h3>No collectors yet</h3><p>Uploaded files run in Taisclann itself. Everything else needs a collector.</p></div> : (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Collector</th><th>Status</th><th>Connections</th><th>Host and version</th><th>Key fingerprint</th><th></th></tr></thead>
            <tbody>
              {items.map((c) => (
                <tr key={c.id}>
                  <td><strong>{c.name}</strong>{c.zone && <div className="muted small">{c.zone}</div>}</td>
                  <td><CollectorStatus c={c} />{c.lastSeen && <div className="muted small">seen {timeAgo(c.lastSeen)}</div>}</td>
                  <td>{c.connections.length === 0 ? <span className="muted">none</span> : c.connections.map((n, i) => <span key={n}>{i > 0 && ', '}<Link to={`/discovery/connections/${n}`}>{n}</Link></span>)}</td>
                  <td className="small">{c.hostname ?? '—'}{c.version && <div className="muted">{c.version}</div>}</td>
                  <td><code>{c.keyFingerprint ?? '—'}</code></td>
                  <td className="right nowrap">
                    {manage && <button className="btn small ghost" onClick={() => act(async () => {
                      const r = await post<{ collector: Collector; joinCode: string; expiresAt: string }>(`/api/collectors/${c.id}/join-code`, {})
                      setJoining({ c: r.collector, code: r.joinCode, exp: r.expiresAt })
                    })}>{c.status === 'awaiting' ? 'New join code' : 'Re-join'}</button>}
                    {manage && <button className="btn small ghost" onClick={() => act(() => put(`/api/collectors/${c.id}`, { disabled: c.status !== 'disabled' }))}>{c.status === 'disabled' ? 'Enable' : 'Disable'}</button>}
                    {manage && <button className="btn small ghost danger" disabled={c.connections.length > 0} title={c.connections.length ? 'Move or delete its connections first' : undefined}
                      onClick={() => confirm(`Remove ${c.name}? It will no longer be able to connect.`) && act(() => del(`/api/collectors/${c.id}`))}>Remove</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted small">Disabling a collector cuts it off at once. Re-joining replaces its keys; secrets sealed to the old keys must then be entered again.</p>
      {adding && (
        <Modal title="Add a collector" onClose={() => setAdding(false)}>
          <NewCollectorForm onCreated={(c, code, exp) => { setAdding(false); setJoining({ c, code, exp }); load() }} />
        </Modal>
      )}
      {joining && (
        <Modal title={`Join ${joining.c.name}`} onClose={() => { setJoining(null); load() }} wide>
          <JoinCode collector={joining.c} code={joining.code} expiresAt={joining.exp} onJoined={load} />
        </Modal>
      )}
    </div>
  )
}
