import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { get, post, type Doc } from '../api'
import { display, useApp } from '../context'
import { Empty, ErrorNote, Modal } from '../components/ui'
import { NewFactSheet } from './Inventory'

interface Suggestion {
  hostname: string
  fqdn: string
  pattern: string
  inUse: boolean
  environment: string
}

// ServerWizard names a server from its environment's convention, then creates
// the server, an A record and the relations between them in one go.
export function ServerWizard({ envs, onClose, onDone }: { envs: Doc[]; onClose: () => void; onDone: () => void }) {
  const [envId, setEnvId] = useState(envs[0]?.id ?? '')
  const [app, setApp] = useState('')
  const [role, setRole] = useState('app')
  const [site, setSite] = useState('')
  const [ip, setIp] = useState('')
  const [os, setOs] = useState('')
  const [kind, setKind] = useState('Virtual machine')
  const [dns, setDns] = useState(true)
  const [s, setS] = useState<Suggestion | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!envId || !app.trim()) return setS(null)
    const t = setTimeout(() => {
      post<Suggestion>('/api/naming/suggest', { environmentId: envId, app, role, site }).then(setS).catch((e) => setError(e.message))
    }, 250)
    return () => clearTimeout(t)
  }, [envId, app, role, site])

  async function create(e: FormEvent) {
    e.preventDefault()
    if (!s) return
    setBusy(true)
    setError(null)
    try {
      const server = await post<Doc>('/api/fs/server', {
        data: { name: s.hostname, environment: s.environment, ipAddress: ip || undefined, os: os || undefined, kind, role, location: site || undefined },
      })
      await post('/api/relations', { fromType: 'server', from: server.id, toType: 'environment', to: envId, type: 'deployed_in' })
      if (dns && ip) {
        const rec = await post<Doc>('/api/fs/dns_record', {
          data: { name: s.fqdn, recordType: ip.includes(':') ? 'AAAA' : 'A', value: ip, ttl: 300, environment: s.environment, visibility: 'Internal' },
        })
        await post('/api/relations', { fromType: 'dns_record', from: rec.id, toType: 'server', to: server.id, type: 'resolves_to' })
      }
      onDone()
    } catch (err: any) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal title="Add a server using a naming convention" onClose={onClose} wide>
      <form onSubmit={create}>
        <ErrorNote error={error} />
        {envs.length === 0 ? <p>Create an environment first: the naming pattern and DNS suffix come from it.</p> : (
          <div className="field-grid">
            <label>Environment
              <select value={envId} onChange={(e) => setEnvId(e.target.value)}>
                {envs.map((e) => <option key={e.id} value={e.id}>{e.data.name}{e.data.code ? ` (${e.data.code})` : ''}</option>)}
              </select>
            </label>
            <label>Application or service code
              <input value={app} onChange={(e) => setApp(e.target.value)} placeholder="e.g. epr" required autoFocus />
            </label>
            <label>Role
              <input value={role} onChange={(e) => setRole(e.target.value)} placeholder="app, db, web…" />
            </label>
            <label>Site (if the pattern uses {'{site}'})
              <input value={site} onChange={(e) => setSite(e.target.value)} />
            </label>
            <label>IP address
              <input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="10.10.1.12" />
            </label>
            <label>Operating system
              <input value={os} onChange={(e) => setOs(e.target.value)} />
            </label>
            <label>Kind
              <select value={kind} onChange={(e) => setKind(e.target.value)}>
                {['Physical', 'Virtual machine', 'Cloud instance', 'Container host'].map((k) => <option key={k}>{k}</option>)}
              </select>
            </label>
            <label className="check"><input type="checkbox" checked={dns} onChange={(e) => setDns(e.target.checked)} /> Also create a DNS record (needs an IP)</label>
          </div>
        )}
        {s && (
          <div className={'name-preview' + (s.inUse ? ' bad' : '')}>
            <div><small>Hostname</small><code>{s.hostname}</code></div>
            <div><small>Fully qualified name</small><code>{s.fqdn}</code></div>
            <div><small>Pattern</small><code>{s.pattern}</code></div>
            {s.inUse && <strong>That name is already in use.</strong>}
          </div>
        )}
        <div className="modal-foot">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button className="btn primary" disabled={!s || s.inUse || busy}>Create server{dns && ip ? ' and DNS record' : ''}</button>
        </div>
      </form>
    </Modal>
  )
}

export default function Environments() {
  const { typeOf, can } = useApp()
  const [envs, setEnvs] = useState<Doc[]>([])
  const [records, setRecords] = useState<Doc[]>([])
  const [servers, setServers] = useState<Doc[]>([])
  const [error, setError] = useState<string | null>(null)
  const [modal, setModal] = useState<'env' | 'dns' | 'server' | null>(null)
  const [envFilter, setEnvFilter] = useState('')

  const load = useCallback(() => {
    Promise.all([
      get<{ items: Doc[] }>('/api/fs/environment?limit=500&sort=name'),
      get<{ items: Doc[] }>('/api/fs/dns_record?limit=1000&sort=name'),
      get<{ items: Doc[] }>('/api/fs/server?limit=1000&sort=name'),
    ])
      .then(([e, d, s]) => { setEnvs(e.items); setRecords(d.items); setServers(s.items) })
      .catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])

  const envType = typeOf('environment')
  const dnsType = typeOf('dns_record')
  const shown = envFilter ? records.filter((r) => r.data.environment === envFilter) : records
  const ips = new Set(servers.map((s) => s.data.ipAddress).filter(Boolean))

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Environments &amp; DNS</h1>
          <p className="muted">Define environments with their DNS suffix and server naming convention, then keep DNS records alongside the servers they point to.</p>
        </div>
        {can('inventory:write') && (
          <div className="row">
            <button className="btn" onClick={() => setModal('env')}>＋ Environment</button>
            <button className="btn" onClick={() => setModal('dns')}>＋ DNS record</button>
            <button className="btn primary" onClick={() => setModal('server')}>＋ Named server</button>
          </div>
        )}
      </div>
      <ErrorNote error={error} />
      <h2>Environments</h2>
      {envs.length === 0 ? <Empty title="No environments yet" /> : (
        <div className="env-cards">
          {envs.map((e) => (
            <Link key={e.id} to={`/fs/environment/${e.id}`} className="card env-card">
              <div className="env-top"><strong>{e.data.name}</strong>{e.data.code && <code>{e.data.code}</code>}</div>
              <dl>
                <dt>DNS suffix</dt><dd>{e.data.dnsSuffix || '—'}</dd>
                <dt>Naming</dt><dd><code>{e.data.namingPattern || '—'}</code></dd>
                <dt>Networks</dt><dd>{display(e.data.networkRange) || '—'}</dd>
                <dt>Servers</dt><dd>{servers.filter((s) => s.data.environment === e.data.name).length}</dd>
              </dl>
            </Link>
          ))}
        </div>
      )}
      <div className="card-head spaced">
        <h2>DNS records</h2>
        <select value={envFilter} onChange={(e) => setEnvFilter(e.target.value)} aria-label="Environment filter">
          <option value="">All environments</option>
          {envs.map((e) => <option key={e.id} value={e.data.name}>{e.data.name}</option>)}
        </select>
      </div>
      {shown.length === 0 ? <Empty title="No DNS records" /> : (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Name</th><th>Type</th><th>Value</th><th>TTL</th><th>Visibility</th><th>Environment</th><th></th></tr></thead>
            <tbody>
              {shown.map((r) => {
                const orphan = ['A', 'AAAA'].includes(r.data.recordType) && r.data.value && !ips.has(r.data.value)
                return (
                  <tr key={r.id}>
                    <td><Link to={`/fs/dns_record/${r.id}`}>{r.data.name}</Link></td>
                    <td><code>{r.data.recordType}</code></td>
                    <td><code>{r.data.value}</code></td>
                    <td>{r.data.ttl}</td>
                    <td>{r.data.visibility}</td>
                    <td>{r.data.environment}</td>
                    <td>{orphan && <span className="sev sev-medium" title="No server in the register has this address">unknown target</span>}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
      {modal === 'env' && envType && <NewFactSheet type={envType} initial={{ namingPattern: '{app}-{env}-{role}{nn}' }} onClose={() => setModal(null)} onCreated={() => { setModal(null); load() }} />}
      {modal === 'dns' && dnsType && <NewFactSheet type={dnsType} initial={{ recordType: 'A', ttl: 300, visibility: 'Internal' }} onClose={() => setModal(null)} onCreated={() => { setModal(null); load() }} />}
      {modal === 'server' && <ServerWizard envs={envs} onClose={() => setModal(null)} onDone={() => { setModal(null); load() }} />}
    </div>
  )
}
