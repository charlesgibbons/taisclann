import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { del, get, post } from '../../api'
import { timeAgo, useApp } from '../../context'
import { ErrorNote, Modal } from '../../components/ui'

interface Token {
  id: string
  name: string
  prefix: string
  scopes: string[]
  ownerId: string
  ownerName: string
  createdAt: string
  expiresAt: string
  revoked: boolean
  lastUsedAt?: string
  lastUsedIp?: string
  allowedCidrs: string[]
}
interface User { id: string; displayName: string; email: string; authSource: string; status: string; roles: string[] }

export default function Tokens() {
  const { me } = useApp()
  const [tokens, setTokens] = useState<Token[]>([])
  const [users, setUsers] = useState<User[]>([])
  const [perms, setPerms] = useState<{ key: string; description: string }[]>([])
  const [error, setError] = useState<string | null>(null)
  const [newSA, setNewSA] = useState(false)
  const [newToken, setNewToken] = useState<string | null>(null) // owner id
  const [shown, setShown] = useState<{ name: string; token: string } | null>(null)

  const load = useCallback(() => {
    Promise.all([get<Token[]>('/api/tokens'), get<User[]>('/api/users'), get<{ key: string; description: string }[]>('/api/permissions')])
      .then(([t, u, p]) => { setTokens(t); setUsers(u); setPerms(p.filter((x) => x.key !== '*')) })
      .catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])

  const services = users.filter((u) => u.authSource === 'service')
  const now = Date.now()
  const status = (t: Token) => t.revoked ? 'revoked' : new Date(t.expiresAt).getTime() < now ? 'expired' : 'active'

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>API tokens</h1>
          <p className="muted">
            Tokens let programs such as discovery collectors call the API. Each token is limited to the scopes you choose (never more than its owner holds),
            is stored only as a hash, and expires. Give collectors their own service account with the Discovery collector role.
          </p>
        </div>
        <button className="btn primary" onClick={() => setNewSA(true)}>＋ Service account</button>
      </div>
      <ErrorNote error={error} />

      <h2>Service accounts</h2>
      {services.length === 0 ? <p className="muted">None yet. A service account is an identity for a program; it cannot sign in to the web interface.</p> : (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Name</th><th>Roles</th><th>Status</th><th>Tokens</th><th></th></tr></thead>
            <tbody>
              {services.map((s) => (
                <tr key={s.id}>
                  <td><strong>{s.displayName}</strong></td>
                  <td>{s.roles.join(', ')}</td>
                  <td><span className={'status ' + s.status}>{s.status}</span></td>
                  <td>{tokens.filter((t) => t.ownerId === s.id && status(t) === 'active').length} active</td>
                  <td className="right"><button className="btn small" disabled={s.status !== 'active'} onClick={() => setNewToken(s.id)}>＋ Token</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="card-head spaced">
        <h2>Tokens</h2>
        <button className="btn small ghost" onClick={() => setNewToken(me?.id ?? '')}>＋ Personal token</button>
      </div>
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Name</th><th>Token</th><th>Owner</th><th>Scopes</th><th>Expires</th><th>Last used</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {tokens.map((t) => (
              <tr key={t.id}>
                <td>{t.name}</td>
                <td><code>{t.prefix}…</code></td>
                <td>{t.ownerName}</td>
                <td className="small">{t.scopes.map((s) => <code key={s} style={{ marginRight: 4 }}>{s}</code>)}</td>
                <td className="nowrap">{new Date(t.expiresAt).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })}</td>
                <td className="muted small">{t.lastUsedAt ? `${timeAgo(t.lastUsedAt)} from ${t.lastUsedIp}` : 'never'}</td>
                <td><span className={'status ' + (status(t) === 'active' ? 'active' : 'disabled')}>{status(t)}</span></td>
                <td className="right">{status(t) === 'active' && (
                  <button className="btn small ghost danger" onClick={async () => {
                    if (!confirm(`Revoke “${t.name}”? Programs using it stop working immediately.`)) return
                    try { await del(`/api/tokens/${t.id}`); load() } catch (e: any) { setError(e.message) }
                  }}>Revoke</button>
                )}</td>
              </tr>
            ))}
            {tokens.length === 0 && <tr><td colSpan={8} className="muted">No tokens yet.</td></tr>}
          </tbody>
        </table>
      </div>

      {newSA && <ServiceAccountForm onClose={() => setNewSA(false)} onDone={() => { setNewSA(false); load() }} />}
      {newToken !== null && (
        <TokenForm owner={users.find((u) => u.id === newToken)} perms={perms} onClose={() => setNewToken(null)}
          onCreated={(name, token) => { setNewToken(null); setShown({ name, token }); load() }} />
      )}
      {shown && (
        <Modal title="Copy your token now" onClose={() => setShown(null)}>
          <div className="note">This is the only time <strong>{shown.name}</strong> will be shown. Store it in your secrets manager or the collector's secret file. Taisclann keeps only a hash.</div>
          <div className="token-box"><code>{shown.token}</code></div>
          <div className="modal-foot">
            <button className="btn" onClick={() => navigator.clipboard?.writeText(shown.token)}>Copy</button>
            <button className="btn primary" onClick={() => setShown(null)}>I have stored it</button>
          </div>
        </Modal>
      )}
    </div>
  )
}

function ServiceAccountForm({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [error, setError] = useState<string | null>(null)
  async function save(e: FormEvent) {
    e.preventDefault()
    try { await post('/api/service-accounts', { name, description, roles: ['collector'] }); onDone() } catch (err: any) { setError(err.message) }
  }
  return (
    <Modal title="New service account" onClose={onClose}>
      <form className="form-col" onSubmit={save}>
        <ErrorNote error={error} />
        <label>Name<input value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Entra ID collector" required autoFocus /></label>
        <label>Description<input value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Where it runs and who looks after it" /></label>
        <p className="muted small">It gets the Discovery collector role (submit discovered items only). You can change its roles on the Users page.</p>
        <div className="modal-foot"><button type="button" className="btn" onClick={onClose}>Cancel</button><button className="btn primary">Create</button></div>
      </form>
    </Modal>
  )
}

function TokenForm({ owner, perms, onClose, onCreated }: { owner?: User; perms: { key: string; description: string }[]; onClose: () => void; onCreated: (name: string, token: string) => void }) {
  const [name, setName] = useState(owner?.authSource === 'service' ? `${owner.displayName} token` : '')
  const [scopes, setScopes] = useState<string[]>(owner?.authSource === 'service' ? ['ingest:write'] : ['inventory:read'])
  const [days, setDays] = useState(90)
  const [cidrs, setCidrs] = useState('')
  const [error, setError] = useState<string | null>(null)
  async function save(e: FormEvent) {
    e.preventDefault()
    try {
      const r = await post<{ token: string }>('/api/tokens', { name, ownerId: owner?.id, scopes, expiresDays: days, allowedCidrs: cidrs.split(',').map((x) => x.trim()).filter(Boolean) })
      onCreated(name, r.token)
    } catch (err: any) { setError(err.message) }
  }
  return (
    <Modal title={`New token for ${owner?.displayName ?? 'you'}`} onClose={onClose}>
      <form className="form-col" onSubmit={save}>
        <ErrorNote error={error} />
        <label>Name<input value={name} onChange={(e) => setName(e.target.value)} required autoFocus /></label>
        <fieldset>
          <legend>Scopes (least privilege: collectors need only ingest:write)</legend>
          <div className="check-list">
            {perms.map((p) => (
              <label key={p.key} className="check">
                <input type="checkbox" checked={scopes.includes(p.key)} onChange={() => setScopes(scopes.includes(p.key) ? scopes.filter((x) => x !== p.key) : [...scopes, p.key])} />
                <span><code>{p.key}</code> <span className="muted small">{p.description}</span></span>
              </label>
            ))}
          </div>
        </fieldset>
        <div className="row">
          <label>Expires after
            <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
              {[7, 30, 90, 180, 365].map((d) => <option key={d} value={d}>{d} days</option>)}
            </select>
          </label>
          <label>Allowed networks (optional)<input value={cidrs} onChange={(e) => setCidrs(e.target.value)} placeholder="10.0.0.0/8, 192.168.1.0/24" /></label>
        </div>
        <div className="modal-foot"><button type="button" className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!scopes.length}>Create token</button></div>
      </form>
    </Modal>
  )
}
