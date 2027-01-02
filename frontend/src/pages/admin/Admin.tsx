import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { del, get, post, put, type FactSheetType, type Field, type RelationType } from '../../api'
import { timeAgo, useApp } from '../../context'
import { ErrorNote, Modal } from '../../components/ui'

interface User {
  id: string
  email: string
  displayName: string
  roles: string[]
  status: string
  authSource: string
  lastLoginAt?: string
  hasPassword: boolean
  oidcProvider?: string
  scimProvider?: string
  linked?: boolean
  mfa?: boolean
}
interface Role {
  key: string
  name: string
  description: string
  permissions: string[]
  builtIn: boolean
  userCount: number
}

function RolePicker({ roles, value, onChange }: { roles: Role[]; value: string[]; onChange: (v: string[]) => void }) {
  return (
    <div className="check-list">
      {roles.map((r) => (
        <label key={r.key} className="check">
          <input type="checkbox" checked={value.includes(r.key)} onChange={() => onChange(value.includes(r.key) ? value.filter((x) => x !== r.key) : [...value, r.key])} />
          <span><strong>{r.name}</strong> <span className="muted small">{r.description}</span></span>
        </label>
      ))}
    </div>
  )
}

export function Users() {
  const { me, config } = useApp()
  const [users, setUsers] = useState<User[]>([])
  const [roles, setRoles] = useState<Role[]>([])
  const [error, setError] = useState<string | null>(null)
  const [editing, setEditing] = useState<User | 'new' | null>(null)
  const [resetting, setResetting] = useState<User | null>(null)

  const load = useCallback(() => {
    Promise.all([get<User[]>('/api/users'), get<Role[]>('/api/roles')])
      .then(([u, r]) => { setUsers(u); setRoles(r) })
      .catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])

  const roleName = (k: string) => roles.find((r) => r.key === k)?.name ?? k

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Users</h1>
          <p className="muted">People who can sign in, and what they can do. Identity providers, their group-to-role mappings and the multi-factor rule are under <a href="/admin/sign-in">Sign-in &amp; identity</a>.</p>
        </div>
        <button className="btn primary" onClick={() => setEditing('new')}>＋ Add user</button>
      </div>
      <ErrorNote error={error} />
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Name</th><th>Email</th><th>Roles</th><th>Sign-in</th><th>Status</th><th>Last sign-in</th><th></th></tr></thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id}>
                <td>{u.displayName}{u.id === me?.id && <span className="pill">you</span>}{u.authSource === 'service' && <span className="pill">service</span>}</td>
                <td>{u.email || <span className="muted">—</span>}</td>
                <td>{u.roles.map(roleName).join(', ')}</td>
                <td>{u.authSource === 'oidc'
                  ? <>{config?.providers?.find((p) => p.id === (u.oidcProvider || (u.linked ? 'env' : '')))?.name ?? 'Single sign-on'}{u.scimProvider && <span className="pill" title="Created and kept up to date by the identity provider (SCIM)">provisioned</span>}{!u.linked && <span className="muted small"> (not signed in yet)</span>}</>
                  : u.authSource === 'service' ? 'Service account (API tokens)' : <>Password{u.mfa && <span className="pill good" title="Signs in with a second step: an authenticator app or a passkey">two-step</span>}</>}</td>
                <td><span className={'status ' + u.status}>{u.status}</span></td>
                <td className="muted">{u.lastLoginAt ? timeAgo(u.lastLoginAt) : 'never'}</td>
                <td className="nowrap right">
                  <button className="btn small ghost" onClick={() => setEditing(u)}>Edit</button>
                  {u.authSource !== 'service' && <button className="btn small ghost" onClick={() => setResetting(u)}>Set password</button>}
                  {u.mfa && u.id !== me?.id && (
                    <button className="btn small ghost" title="For a lost phone or key: they set up two-step sign-in again at their next sign-in" onClick={async () => {
                      if (!confirm(`Clear two-step sign-in for ${u.email}? Their authenticator app, passkeys and recovery codes stop working, and their sessions end.`)) return
                      try { await post(`/api/users/${u.id}/mfa/reset`); load() } catch (e: any) { setError(e.message) }
                    }}>Reset two-step</button>
                  )}
                  {u.id !== me?.id && (
                    <button className="btn small ghost danger" onClick={async () => {
                      if (!confirm(`Delete ${u.email}? Their sessions end immediately.`)) return
                      try { await del(`/api/users/${u.id}`); load() } catch (e: any) { setError(e.message) }
                    }}>Delete</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {editing && <UserForm user={editing === 'new' ? null : editing} roles={roles} providers={config?.providers ?? []}
        onClose={() => setEditing(null)} onSaved={() => { setEditing(null); load() }} />}
      {resetting && <PasswordForm user={resetting} onClose={() => setResetting(null)} />}
    </div>
  )
}

function UserForm({ user, roles, providers, onClose, onSaved }: { user: User | null; roles: Role[]; providers: { id: string; name: string }[]; onClose: () => void; onSaved: () => void }) {
  const oidc = providers.length > 0
  const [provider, setProvider] = useState(providers.length === 1 ? providers[0].id : '')
  const [email, setEmail] = useState(user?.email ?? '')
  const [name, setName] = useState(user?.displayName ?? '')
  const [userRoles, setUserRoles] = useState<string[]>(user?.roles ?? ['viewer'])
  const [status, setStatus] = useState(user?.status ?? 'active')
  const [source, setSource] = useState(oidc ? 'oidc' : 'local')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  async function save(e: FormEvent) {
    e.preventDefault()
    try {
      if (user) await put(`/api/users/${user.id}`, { displayName: name, roles: userRoles, status })
      else await post('/api/users', { email, displayName: name, roles: userRoles, authSource: source, password: source === 'local' ? password : '', provider: source === 'oidc' ? provider : '' })
      onSaved()
    } catch (err: any) {
      setError(err.message)
    }
  }
  return (
    <Modal title={user ? `Edit ${user.email}` : 'Add user'} onClose={onClose}>
      <form onSubmit={save} className="form-col">
        <ErrorNote error={error} />
        {!user && <label>Email<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus /></label>}
        <label>Display name<input value={name} onChange={(e) => setName(e.target.value)} /></label>
        {!user && (
          <label>Signs in with
            <select value={source} onChange={(e) => setSource(e.target.value)}>
              <option value="local">Password</option>
              <option value="oidc" disabled={!oidc}>Single sign-on{oidc ? '' : ' (not configured)'}</option>
            </select>
          </label>
        )}
        {!user && source === 'local' && (
          <label>Initial password (at least 12 characters; ask them to change it)
            <input type="password" autoComplete="new-password" minLength={12} value={password} onChange={(e) => setPassword(e.target.value)} required />
          </label>
        )}
        {!user && source === 'oidc' && providers.length > 1 && (
          <label>Identity provider
            <select value={provider} onChange={(e) => setProvider(e.target.value)}>
              <option value="">Any (the first they sign in with)</option>
              {providers.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </label>
        )}
        {!user && source === 'oidc' && <p className="muted small">Their account is linked the first time they sign in with single sign-on using this verified email address. If the provider maps groups to roles, those roles replace these at each sign-in.</p>}
        <fieldset><legend>Roles</legend><RolePicker roles={roles} value={userRoles} onChange={setUserRoles} /></fieldset>
        {user && (
          <label>Status
            <select value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="active">Active</option>
              <option value="disabled">Disabled (signs them out everywhere)</option>
            </select>
          </label>
        )}
        <div className="modal-foot">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button className="btn primary" disabled={userRoles.length === 0}>Save</button>
        </div>
      </form>
    </Modal>
  )
}

function PasswordForm({ user, onClose }: { user: User; onClose: () => void }) {
  const [pw, setPw] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  async function save(e: FormEvent) {
    e.preventDefault()
    try {
      await post(`/api/users/${user.id}/password`, { password: pw })
      setDone(true)
    } catch (err: any) {
      setError(err.message)
    }
  }
  return (
    <Modal title={`Set password for ${user.email}`} onClose={onClose}>
      <form onSubmit={save} className="form-col">
        <ErrorNote error={error} />
        {done ? <div className="note good">Password set. Their existing sessions have been ended.</div> : (
          <label>New password (at least 12 characters)
            <input type="password" autoComplete="new-password" minLength={12} value={pw} onChange={(e) => setPw(e.target.value)} required autoFocus />
          </label>
        )}
        <div className="modal-foot">
          <button type="button" className="btn" onClick={onClose}>{done ? 'Close' : 'Cancel'}</button>
          {!done && <button className="btn primary">Set password</button>}
        </div>
      </form>
    </Modal>
  )
}

export function Roles() {
  const [roles, setRoles] = useState<Role[]>([])
  const [perms, setPerms] = useState<{ key: string; description: string }[]>([])
  const [error, setError] = useState<string | null>(null)
  const [editing, setEditing] = useState<Partial<Role> | null>(null)

  const load = useCallback(() => {
    Promise.all([get<Role[]>('/api/roles'), get<{ key: string; description: string }[]>('/api/permissions')])
      .then(([r, p]) => { setRoles(r); setPerms(p) })
      .catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])

  async function save(e: FormEvent) {
    e.preventDefault()
    if (!editing) return
    const key = editing.key || (editing.name ?? '').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '')
    try {
      await put(`/api/roles/${key}`, { name: editing.name, description: editing.description ?? '', permissions: editing.permissions ?? [] })
      setEditing(null)
      load()
    } catch (err: any) {
      setError(err.message)
    }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Roles &amp; permissions</h1>
          <p className="muted">A role is a named set of permissions. Users can hold several roles; their permissions add up.</p>
        </div>
        <button className="btn primary" onClick={() => setEditing({ permissions: ['inventory:read'] })}>＋ New role</button>
      </div>
      <ErrorNote error={error} />
      <div className="table-wrap">
        <table className="table matrix">
          <thead>
            <tr>
              <th>Role</th>
              {perms.map((p) => <th key={p.key} title={p.description} className="rot"><span>{p.key}</span></th>)}
              <th>Users</th><th></th>
            </tr>
          </thead>
          <tbody>
            {roles.map((r) => (
              <tr key={r.key}>
                <td><strong>{r.name}</strong>{r.builtIn && <span className="pill">built-in</span>}<br /><span className="muted small">{r.description}</span></td>
                {perms.map((p) => (
                  <td key={p.key} className="center">{r.permissions.includes(p.key) || r.permissions.includes('*') ? '✓' : ''}</td>
                ))}
                <td className="center">{r.userCount}</td>
                <td className="nowrap right">
                  <button className="btn small ghost" onClick={() => setEditing(r)}>Edit</button>
                  {!r.builtIn && (
                    <button className="btn small ghost danger" onClick={async () => {
                      try { await del(`/api/roles/${r.key}`); load() } catch (e: any) { setError(e.message) }
                    }}>Delete</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {editing && (
        <Modal title={editing.key ? `Edit ${editing.name}` : 'New role'} onClose={() => setEditing(null)}>
          <form onSubmit={save} className="form-col">
            <label>Name<input value={editing.name ?? ''} onChange={(e) => setEditing({ ...editing, name: e.target.value })} required autoFocus /></label>
            <label>Description<input value={editing.description ?? ''} onChange={(e) => setEditing({ ...editing, description: e.target.value })} /></label>
            <fieldset>
              <legend>Permissions</legend>
              <div className="check-list">
                {perms.map((p) => (
                  <label key={p.key} className="check">
                    <input type="checkbox" checked={(editing.permissions ?? []).includes(p.key)}
                      disabled={editing.key === 'admin' && p.key === '*'}
                      onChange={() => {
                        const cur = editing.permissions ?? []
                        setEditing({ ...editing, permissions: cur.includes(p.key) ? cur.filter((x) => x !== p.key) : [...cur, p.key] })
                      }} />
                    <span><code>{p.key}</code> <span className="muted small">{p.description}</span></span>
                  </label>
                ))}
              </div>
            </fieldset>
            <div className="modal-foot">
              <button type="button" className="btn" onClick={() => setEditing(null)}>Cancel</button>
              <button className="btn primary">Save role</button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  )
}

export function Audit() {
  const [items, setItems] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const [q, setQ] = useState('')
  const [action, setAction] = useState('')
  const [offset, setOffset] = useState(0)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    const p = new URLSearchParams({ limit: '100', offset: String(offset) })
    if (q) p.set('q', q)
    if (action) p.set('action', action)
    const t = setTimeout(() => {
      get<{ items: any[]; total: number }>(`/api/audit?${p}`).then((r) => { setItems(r.items); setTotal(r.total) }).catch((e) => setError(e.message))
    }, 200)
    return () => clearTimeout(t)
  }, [q, action, offset])
  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Audit log</h1>
          <p className="muted">Every change, sign-in and export. Field values are not copied into the log, only which fields changed.</p>
        </div>
      </div>
      <ErrorNote error={error} />
      <div className="filters">
        <input className="grow" placeholder="Search the log…" value={q} onChange={(e) => { setQ(e.target.value); setOffset(0) }} />
        <select value={action} onChange={(e) => { setAction(e.target.value); setOffset(0) }} aria-label="Action">
          <option value="">All actions</option>
          {['create', 'update', 'delete', 'login', 'login_failed', 'logout', 'export', 'import', 'password_changed', 'password_reset', 'setup'].map((a) => <option key={a}>{a}</option>)}
        </select>
      </div>
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>When</th><th>Who</th><th>Action</th><th>What</th><th>Fields</th><th>Address</th></tr></thead>
          <tbody>
            {items.map((a) => (
              <tr key={a.id}>
                <td className="nowrap">{new Date(a.at).toLocaleString('en-GB')}</td>
                <td>{a.actorName ?? '—'}</td>
                <td><span className={'act act-' + a.action}>{a.action}</span></td>
                <td>{a.collection ? <span className="muted">{a.collection}: </span> : null}{a.docName}</td>
                <td className="muted small">{(a.fields ?? []).join(', ')}</td>
                <td className="muted small">{a.ip}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="pager">
        <button className="btn small" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 100))}>Newer</button>
        <span>{total === 0 ? 0 : offset + 1}–{Math.min(total, offset + 100)} of {total}</span>
        <button className="btn small" disabled={offset + 100 >= total} onClick={() => setOffset(offset + 100)}>Older</button>
      </div>
    </div>
  )
}

export function Settings() {
  const { can, refresh } = useApp()
  const [s, setS] = useState<any>(null)
  const [org, setOrg] = useState('')
  const [msg, setMsg] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    get('/api/settings').then((r) => { setS(r); setOrg(r.organisationName) }).catch((e) => setError(e.message))
  }, [])
  if (!s) return <ErrorNote error={error} />
  const yes = (b: boolean) => (b ? <span className="status active">yes</span> : <span className="status disabled">no</span>)
  return (
    <div>
      <div className="page-head"><div><h1>Settings &amp; security</h1><p className="muted">Taisclann {s.version}</p></div></div>
      <ErrorNote error={error} />
      {can('settings:manage') && (
        <form className="card form-col narrow" onSubmit={async (e) => {
          e.preventDefault()
          try { await put('/api/settings', { organisationName: org }); setMsg('Saved.'); await refresh() } catch (err: any) { setError(err.message) }
        }}>
          <h2>Organisation</h2>
          {msg && <div className="note good">{msg}</div>}
          <label>Organisation name<input value={org} onChange={(e) => setOrg(e.target.value)} /></label>
          <div className="row end"><button className="btn primary">Save</button></div>
        </form>
      )}
      {s.store && (
        <section className="card">
          <h2>Data protection</h2>
          <dl className="facts">
            <div><dt>Storage engine</dt><dd>{s.store.engine} {s.store.engineVersion}</dd></div>
            <div><dt>Encrypted at rest</dt><dd>{yes(s.store.encryptedAtRest)} {s.store.encryptionCipher}</dd></div>
            <div><dt>Persists to disk</dt><dd>{yes(s.store.persistsToDisk)}</dd></div>
            <div><dt>Transport</dt><dd>{s.tlsMode === 'proxy' ? 'TLS terminated by reverse proxy' : s.tlsMode === 'self-signed' ? 'TLS 1.2+ (self-signed certificate: evaluation only)' : 'TLS 1.2+ with your certificate'}</dd></div>
            <div><dt>Public URL</dt><dd>{s.publicUrl}</dd></div>
            <div><dt>Session lifetime</dt><dd>{s.sessionTtl} (idle timeout {s.sessionIdle})</dd></div>
          </dl>
          {!s.store.encryptedAtRest && <div className="note error">This instance is running with the in-memory store. Data is not saved. Do not use it for real data.</div>}
        </section>
      )}
      {can('settings:manage') && s.store?.persistsToDisk && <Backups />}
      <section className="card">
        <h2>Single sign-on</h2>
        <p className="muted">{s.oidcEnabled ? 'Single sign-on is on.' : 'No identity provider yet.'} Identity providers, mapping their groups to roles, requiring multi-factor sign-in and turning passwords off are under <a href="/admin/sign-in">Sign-in &amp; identity</a>.</p>
      </section>
      <section className="card">
        <h2>SCIM provisioning</h2>
        <p className="muted">Planned. The endpoint <code>/scim/v2</code> is reserved and currently answers 501 Not Implemented.</p>
      </section>
    </div>
  )
}

const fieldTypes: Field['type'][] = ['text', 'textarea', 'select', 'number', 'date', 'tags', 'reference', 'url']

export function Metamodel() {
  const { types, relationTypes, reloadMetamodel } = useApp()
  const [editing, setEditing] = useState<FactSheetType | null>(null)
  const [rel, setRel] = useState<RelationType | null>(null)
  const [error, setError] = useState<string | null>(null)

  async function saveType(e: FormEvent) {
    e.preventDefault()
    if (!editing) return
    const key = editing.key || editing.label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '')
    try {
      await put(`/api/metamodel/types/${key}`, { ...editing, key, fields: editing.fields.filter((f) => f.key) })
      setEditing(null)
      await reloadMetamodel()
    } catch (err: any) {
      setError(err.message)
    }
  }
  const setField = (i: number, f: Partial<Field>) => editing && setEditing({ ...editing, fields: editing.fields.map((x, j) => (j === i ? { ...x, ...f } : x)) })

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Metamodel</h1>
          <p className="muted">Fact sheet types, their suggested fields and the relation vocabulary. These shape forms and completeness scores; documents themselves stay schemaless.</p>
        </div>
        <button className="btn primary" onClick={() => setEditing({ key: '', label: '', plural: '', colour: '#5470c6', icon: '', group: 'Technology', fields: [{ key: 'name', label: 'Name', type: 'text', recommended: true }], order: 100 })}>＋ New type</button>
      </div>
      <ErrorNote error={error} />
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Type</th><th>Group</th><th>Fields</th><th>Recommended</th><th></th></tr></thead>
          <tbody>
            {types.map((t) => (
              <tr key={t.key}>
                <td><i className="dot" style={{ background: t.colour }} /> <strong>{t.label}</strong> <code className="muted">{t.key}</code></td>
                <td>{t.group}</td>
                <td>{t.fields.length}</td>
                <td>{t.fields.filter((f) => f.recommended).length}</td>
                <td className="right nowrap">
                  <button className="btn small ghost" onClick={() => setEditing(JSON.parse(JSON.stringify(t)))}>Edit</button>
                  <button className="btn small ghost danger" onClick={async () => {
                    if (!confirm(`Delete the ${t.label} type? Only possible when no fact sheets use it.`)) return
                    try { await del(`/api/metamodel/types/${t.key}`); await reloadMetamodel() } catch (e: any) { setError(e.message) }
                  }}>Delete</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="card-head spaced">
        <h2>Relation types</h2>
        <button className="btn small" onClick={() => setRel({ key: '', label: '', inverse: '' })}>＋ New relation type</button>
      </div>
      <div className="chip-row">
        {relationTypes.map((r) => (
          <button key={r.key} className="chip" onClick={() => setRel({ ...r })} title={`inverse: ${r.inverse}`}>{r.label}</button>
        ))}
      </div>

      {editing && (
        <Modal title={editing.key ? `Edit ${editing.label}` : 'New fact sheet type'} onClose={() => setEditing(null)} wide>
          <form onSubmit={saveType}>
            <div className="field-grid">
              <label>Label<input value={editing.label} onChange={(e) => setEditing({ ...editing, label: e.target.value })} required /></label>
              <label>Plural<input value={editing.plural} onChange={(e) => setEditing({ ...editing, plural: e.target.value })} /></label>
              <label>Group<input value={editing.group} onChange={(e) => setEditing({ ...editing, group: e.target.value })} /></label>
              <label>Colour<input type="color" value={editing.colour} onChange={(e) => setEditing({ ...editing, colour: e.target.value })} /></label>
              <label className="span2">Description<input value={editing.description ?? ''} onChange={(e) => setEditing({ ...editing, description: e.target.value })} /></label>
            </div>
            <h3>Fields</h3>
            <p className="muted small">A <strong>sensitive</strong> field is encrypted again under its own key and shown as [restricted] to anyone without the <code>sensitive:read</code> permission (administrators have it). It cannot be searched.</p>
            <table className="table compact">
              <thead><tr><th>Key</th><th>Label</th><th>Type</th><th>Options / target</th><th title="Recommended: counts towards completeness">Rec.</th><th title="Sensitive: encrypted again and shown only to people with the sensitive:read permission">Sensitive</th><th></th></tr></thead>
              <tbody>
                {editing.fields.map((f, i) => (
                  <tr key={i}>
                    <td><input value={f.key} onChange={(e) => setField(i, { key: e.target.value.replace(/[^A-Za-z0-9_]/g, '') })} disabled={f.key === 'name' && i === 0} /></td>
                    <td><input value={f.label} onChange={(e) => setField(i, { label: e.target.value })} /></td>
                    <td>
                      <select value={f.type} onChange={(e) => setField(i, { type: e.target.value as Field['type'] })}>
                        {fieldTypes.map((t) => <option key={t}>{t}</option>)}
                      </select>
                    </td>
                    <td>
                      {f.type === 'select' && <input value={(f.options ?? []).join('; ')} placeholder="option; option" onChange={(e) => setField(i, { options: e.target.value.split(';').map((s) => s.trim()).filter(Boolean) })} />}
                      {f.type === 'reference' && (
                        <select value={f.refType ?? ''} onChange={(e) => setField(i, { refType: e.target.value })}>
                          <option value="">—</option>
                          {types.map((t) => <option key={t.key} value={t.key}>{t.label}</option>)}
                        </select>
                      )}
                    </td>
                    <td className="center"><input type="checkbox" checked={!!f.recommended} onChange={(e) => setField(i, { recommended: e.target.checked })} aria-label={`${f.label || f.key} is recommended`} /></td>
                    <td className="center"><input type="checkbox" checked={!!f.sensitive} disabled={f.key === 'name'} onChange={(e) => setField(i, { sensitive: e.target.checked })} aria-label={`${f.label || f.key} is sensitive`} /></td>
                    <td>{!(f.key === 'name' && i === 0) && <button type="button" className="icon-btn" onClick={() => setEditing({ ...editing, fields: editing.fields.filter((_, j) => j !== i) })}>×</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <button type="button" className="btn small" onClick={() => setEditing({ ...editing, fields: [...editing.fields, { key: '', label: '', type: 'text' }] })}>＋ Field</button>
            <div className="modal-foot">
              <button type="button" className="btn" onClick={() => setEditing(null)}>Cancel</button>
              <button className="btn primary">Save type</button>
            </div>
          </form>
        </Modal>
      )}
      {rel && (
        <Modal title={rel.key ? 'Edit relation type' : 'New relation type'} onClose={() => setRel(null)}>
          <form className="form-col" onSubmit={async (e) => {
            e.preventDefault()
            const key = rel.key || rel.label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '')
            try { await put(`/api/metamodel/relations/${key}`, rel); setRel(null); await reloadMetamodel() } catch (err: any) { setError(err.message) }
          }}>
            <label>Label (A … B)<input value={rel.label} onChange={(e) => setRel({ ...rel, label: e.target.value })} placeholder="depends on" required /></label>
            <label>Inverse (B … A)<input value={rel.inverse} onChange={(e) => setRel({ ...rel, inverse: e.target.value })} placeholder="is depended on by" required /></label>
            <div className="modal-foot">
              <button type="button" className="btn" onClick={() => setRel(null)}>Cancel</button>
              <button className="btn primary">Save</button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  )
}

interface BackupInfo { file: string; at: string; bytes: number; documents: number; verified: boolean; tookSeconds: number; engine: string }
interface BackupState { configured: boolean; folder: string; everyHours: number; keepDays: number; running: boolean; backups: BackupInfo[]; lastError?: string; lastErrorAt?: string; unavailable?: string }

// Backups: scheduled encrypted copies of the whole database, each checked.
function Backups() {
  const [st, setSt] = useState<BackupState | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const load = useCallback(() => { get<BackupState>('/api/backups').then(setSt).catch((e) => setError(e.message)) }, [])
  useEffect(load, [load])
  if (!st) return null
  const size = (b: number) => b > 1 << 20 ? `${(b / (1 << 20)).toFixed(1)} MB` : `${Math.max(1, Math.round(b / 1024))} KB`
  const now = async () => {
    setBusy(true); setError(null)
    try { await post('/api/backups'); load() } catch (e: any) { setError(e.message) } finally { setBusy(false) }
  }
  return (
    <section className="card">
      <div className="card-head">
        <h2>Backups</h2>
        {st.configured && <button className="btn small" onClick={now} disabled={busy || st.running}>{busy || st.running ? 'Backing up…' : 'Back up now'}</button>}
      </div>
      <ErrorNote error={error} />
      {!st.configured ? (
        <p className="muted small">Scheduled backups are off. Set <code>TAISCLANN_BACKUP_DIR</code> and <code>TAISCLANN_BACKUP_KEY_FILE</code> (a key of its own, made with <code>taisclann gen-key</code>) to copy the whole database there every day, encrypted and checked.</p>
      ) : (
        <>
          <p className="muted small">Every {st.everyHours} hours to <code>{st.folder}</code>, kept {st.keepDays} days, encrypted with the backup key and checked by opening each copy after it is written.</p>
          {st.lastError && <div className="note error">The last backup failed{st.lastErrorAt ? ` (${timeAgo(st.lastErrorAt)})` : ''}: {st.lastError}</div>}
          {st.unavailable && <div className="note error">{st.unavailable}</div>}
          {st.backups.length === 0 ? <p className="muted">No backups yet.</p> : (
            <div className="table-wrap">
              <table className="table compact">
                <thead><tr><th>When</th><th>File</th><th>Size</th><th>Records</th><th>Checked</th></tr></thead>
                <tbody>
                  {st.backups.slice(0, 10).map((b) => (
                    <tr key={b.file}>
                      <td className="nowrap">{new Date(b.at).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })}</td>
                      <td className="small break"><code>{b.file}</code></td>
                      <td className="nowrap">{size(b.bytes)}</td>
                      <td>{b.documents.toLocaleString('en-GB')}</td>
                      <td>{b.verified ? 'Opens with the backup key' : 'Not checked'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </section>
  )
}
