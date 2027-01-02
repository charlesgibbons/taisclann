import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { del, get, post, put } from '../../api'
import { useApp } from '../../context'
import { ErrorNote, Modal } from '../../components/ui'

interface Mapping { group: string; roles: string[] }
interface Provider {
  id: string
  name: string
  issuer: string
  clientId: string
  hasClientSecret: boolean
  scopes: string[]
  enabled: boolean
  autoProvision: boolean
  defaultRole: string
  groupsClaim: string
  roleMappings: Mapping[]
  syncRoles: boolean
  unmappedAction: 'default' | 'deny'
  requireMfa: boolean
  mfaAmr: string[]
  acrValues: string
  managedBy: 'environment' | 'taisclann'
  redirectUrl: string
}
interface Role { key: string; name: string }
interface User { id: string; email: string; displayName: string; roles: string[]; status: string; hasPassword: boolean }
interface Policy { ssoOnly: boolean; emergencyUserId: string; mfaForAdmins?: boolean }

const blank: Provider = {
  id: '', name: '', issuer: '', clientId: '', hasClientSecret: false, scopes: ['openid', 'profile', 'email'], enabled: true,
  autoProvision: false, defaultRole: 'viewer', groupsClaim: 'groups', roleMappings: [], syncRoles: true, unmappedAction: 'default',
  requireMfa: true, mfaAmr: ['mfa'], acrValues: '', managedBy: 'taisclann', redirectUrl: '',
}

// Starting points for common providers: the issuer pattern and the claim
// that carries groups.
const presets: { name: string; issuer: string; groupsClaim: string; note: string }[] = [
  { name: 'Microsoft Entra ID', issuer: 'https://login.microsoftonline.com/<tenant-id>/v2.0', groupsClaim: 'roles',
    note: 'Use app roles (the roles claim) rather than group object IDs. Entra ID v2 tokens carry no amr claim, so require MFA with a Conditional Access policy on the app and leave the check below off.' },
  { name: 'Okta', issuer: 'https://<your-org>.okta.com', groupsClaim: 'groups',
    note: 'Add a groups claim to the app (Sign On → OpenID Connect ID Token → Groups claim). Okta sends amr, so the MFA check works.' },
  { name: 'Google Workspace', issuer: 'https://accounts.google.com', groupsClaim: 'groups',
    note: 'Google sends no groups or amr claims: map nothing here and enforce 2-Step Verification in the Google Admin console.' },
  { name: 'Keycloak', issuer: 'https://<host>/realms/<realm>', groupsClaim: 'groups',
    note: 'Add a Group Membership mapper (full path off) to the client. For MFA, set ACR values to your step-up level.' },
]

export function SignIn() {
  const { refresh } = useApp()
  const reloadConfig = () => void refresh()
  const [providers, setProviders] = useState<Provider[]>([])
  const [roles, setRoles] = useState<Role[]>([])
  const [users, setUsers] = useState<User[]>([])
  const [policy, setPolicy] = useState<Policy>({ ssoOnly: false, emergencyUserId: '' })
  const [editing, setEditing] = useState<Provider | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState<string | null>(null)

  const load = useCallback(() => {
    Promise.all([get<Provider[]>('/api/identity-providers'), get<Role[]>('/api/roles'), get<User[]>('/api/users'), get<Policy>('/api/sign-in-policy')])
      .then(([p, r, u, pol]) => { setProviders(p); setRoles(r); setUsers(u); setPolicy(pol) })
      .catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])

  const roleName = (k: string) => roles.find((r) => r.key === k)?.name ?? k
  const admins = users.filter((u) => u.status === 'active' && u.hasPassword && u.roles.includes('admin'))

  async function savePolicy(next: Policy) {
    setError(null)
    setSaved(null)
    try {
      setPolicy(await put<Policy>('/api/sign-in-policy', next))
      setSaved(next.ssoOnly ? 'Passwords are off. Everyone else signed in with a password has been signed out.' : 'Passwords are allowed.')
      reloadConfig?.()
    } catch (e: any) {
      setError(e.message)
    }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Sign-in &amp; identity</h1>
          <p className="muted">Sign in through your identity providers, with their groups deciding people's roles and multi-factor sign-in required. Each provider gets its own button on the sign-in page.</p>
        </div>
        <button className="btn primary" onClick={() => setEditing({ ...blank })}>＋ Add identity provider</button>
      </div>
      <ErrorNote error={error} />
      {saved && <div className="note good">{saved}</div>}

      {providers.length === 0 ? (
        <section className="card">
          <h2>No identity providers yet</h2>
          <p className="muted">Add Microsoft Entra ID, Okta, Google, Keycloak or any OpenID Connect provider.</p>
        </section>
      ) : providers.map((p) => (
        <section key={p.id} className="card">
          <div className="card-head">
            <h2>{p.name}</h2>
            {!p.enabled && <span className="pill">turned off</span>}
            {p.managedBy === 'environment' && <span className="pill" title="Issuer and client come from TAISCLANN_OIDC_* settings">from environment</span>}
            <button className="btn small" onClick={() => setEditing(p)}>Edit</button>
            {p.managedBy !== 'environment' && (
              <button className="btn small ghost danger" onClick={async () => {
                if (!confirm(`Remove ${p.name}? People who sign in with it will no longer be able to.`)) return
                try { await del(`/api/identity-providers/${p.id}`); load(); reloadConfig?.() } catch (e: any) { setError(e.message) }
              }}>Remove</button>
            )}
          </div>
          <dl className="facts">
            <div><dt>Issuer</dt><dd><code>{p.issuer}</code></dd></div>
            <div><dt>Client ID</dt><dd><code>{p.clientId}</code></dd></div>
            <div><dt>Multi-factor sign-in</dt><dd>{p.requireMfa ? `Required (amr ${p.mfaAmr.join(', ')}${p.acrValues ? `, or acr ${p.acrValues}` : ''})` : 'Left to the provider'}</dd></div>
            <div><dt>Roles</dt><dd>{p.roleMappings.length === 0 ? 'Set in Taisclann' : `From the ${p.groupsClaim} claim${p.syncRoles ? ', at every sign-in' : ', when the account is created'}`}</dd></div>
            <div><dt>New people</dt><dd>{p.autoProvision ? 'Accounts created at first sign-in' : 'Must be added in Users first'}</dd></div>
            <div><dt>Not in a mapped group</dt><dd>{p.unmappedAction === 'deny' ? 'Refused' : `Gets ${roleName(p.defaultRole)}`}</dd></div>
          </dl>
          {p.roleMappings.length > 0 && (
            <div className="table-wrap" style={{ marginTop: 10 }}>
              <table className="table">
                <thead><tr><th>Group at the provider</th><th>Roles in Taisclann</th></tr></thead>
                <tbody>{p.roleMappings.map((m) => <tr key={m.group}><td><code>{m.group}</code></td><td>{m.roles.map(roleName).join(', ')}</td></tr>)}</tbody>
              </table>
            </div>
          )}
          <Provisioning provider={p} onError={setError} />
        </section>
      ))}

      <section className="card">
        <h2>Passwords</h2>
        <p className="muted">
          With passwords off, everyone signs in through an identity provider, except one emergency administrator, for when the providers are unreachable.
          Every emergency sign-in is in the audit log. API tokens are not affected. If no one can sign in at all, run <code>taisclann allow-passwords</code> on the server.
        </p>
        <label className="check">
          <input type="checkbox" checked={policy.ssoOnly} onChange={(e) => setPolicy({ ...policy, ssoOnly: e.target.checked })} />
          <span><strong>Turn passwords off</strong> (single sign-on only)</span>
        </label>
        {policy.ssoOnly && (
          <label>Emergency administrator
            <select value={policy.emergencyUserId} onChange={(e) => setPolicy({ ...policy, emergencyUserId: e.target.value })}>
              <option value="">Choose…</option>
              {admins.map((u) => <option key={u.id} value={u.id}>{u.displayName} ({u.email})</option>)}
            </select>
            <span className="muted small">An active administrator with a password. Keep the password somewhere safe, such as a sealed envelope or a vault.</span>
          </label>
        )}
        <label className="check">
          <input type="checkbox" checked={!!policy.mfaForAdmins} onChange={(e) => setPolicy({ ...policy, mfaForAdmins: e.target.checked })} />
          <span><strong>Administrators must use two-step sign-in</strong> when they sign in with a password (an authenticator app or a passkey). One who has not set it up is asked to at their next sign-in, and can do nothing else until they have. Single sign-on accounts get this from their identity provider.</span>
        </label>
        <div className="row" style={{ marginTop: 10 }}>
          <button className="btn primary" onClick={() => savePolicy(policy)}>Save</button>
        </div>
      </section>

      {editing && <ProviderForm provider={editing} roles={roles} onClose={() => setEditing(null)}
        onSaved={() => { setEditing(null); load(); reloadConfig?.() }} />}
    </div>
  )
}

function ProviderForm({ provider, roles, onClose, onSaved }: { provider: Provider; roles: Role[]; onClose: () => void; onSaved: () => void }) {
  const [p, setP] = useState<Provider>(provider)
  const [secret, setSecret] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [test, setTest] = useState<{ ok: boolean; detail: string } | null>(null)
  const [note, setNote] = useState<string | null>(null)
  const env = p.managedBy === 'environment'
  const isNew = !p.id
  const set = <K extends keyof Provider>(k: K, v: Provider[K]) => setP((x) => ({ ...x, [k]: v }))

  async function save(e: FormEvent) {
    e.preventDefault()
    setError(null)
    const body: Record<string, unknown> = {
      name: p.name, enabled: p.enabled, autoProvision: p.autoProvision, defaultRole: p.defaultRole, groupsClaim: p.groupsClaim,
      roleMappings: p.roleMappings.filter((m) => m.group.trim()), syncRoles: p.syncRoles, unmappedAction: p.unmappedAction,
      requireMfa: p.requireMfa, mfaAmr: p.mfaAmr, acrValues: p.acrValues,
    }
    if (!env) Object.assign(body, { issuer: p.issuer, clientId: p.clientId, clientSecret: secret, scopes: p.scopes })
    try {
      if (isNew) await post('/api/identity-providers', body)
      else await put(`/api/identity-providers/${p.id}`, body)
      onSaved()
    } catch (err: any) {
      setError(err.message)
    }
  }

  async function runTest() {
    setTest(null)
    try { setTest(await post('/api/identity-providers/test', { issuer: p.issuer })) } catch (e: any) { setTest({ ok: false, detail: e.message }) }
  }

  return (
    <Modal title={isNew ? 'Add identity provider' : `Edit ${provider.name}`} onClose={onClose} wide>
      <form onSubmit={save} className="form-col">
        <ErrorNote error={error} />
        {isNew && (
          <div className="row">
            <span className="muted small">Start from:</span>
            {presets.map((x) => (
              <button type="button" key={x.name} className="btn small ghost" onClick={() => {
                setP((cur) => ({ ...cur, name: cur.name || x.name, issuer: x.issuer, groupsClaim: x.groupsClaim,
                  requireMfa: x.name === 'Okta' || x.name === 'Keycloak' }))
                setNote(x.note)
              }}>{x.name}</button>
            ))}
          </div>
        )}
        {note && <div className="note">{note}</div>}

        <fieldset>
          <legend>Connection</legend>
          <label>Name on the sign-in button<input value={p.name} onChange={(e) => set('name', e.target.value)} required maxLength={60} /></label>
          {env ? (
            <p className="muted small">Issuer <code>{p.issuer}</code> and client <code>{p.clientId}</code> come from the <code>TAISCLANN_OIDC_*</code> settings: change them there.</p>
          ) : (
            <>
              <label>Issuer
                <div className="row">
                  <input value={p.issuer} onChange={(e) => set('issuer', e.target.value)} required placeholder="https://login.example.org" style={{ flex: 1 }} />
                  <button type="button" className="btn" onClick={runTest} disabled={!p.issuer}>Test</button>
                </div>
              </label>
              {test && <div className={'note ' + (test.ok ? 'good' : 'error')}>{test.detail}</div>}
              <div className="row">
                <label>Client ID<input value={p.clientId} onChange={(e) => set('clientId', e.target.value)} required /></label>
                <label>Client secret
                  <input type="password" autoComplete="new-password" value={secret} onChange={(e) => setSecret(e.target.value)}
                    placeholder={p.hasClientSecret ? 'Saved: leave empty to keep it' : 'If the provider gave one'} />
                </label>
              </div>
              <label>Scopes<input value={p.scopes.join(' ')} onChange={(e) => set('scopes', e.target.value.split(/\s+/).filter(Boolean))} /></label>
            </>
          )}
          <p className="muted small">Register this redirect URL with the provider: <code>{p.redirectUrl || `${location.origin}/api/auth/oidc/callback`}</code></p>
          <label className="check"><input type="checkbox" checked={p.enabled} onChange={(e) => set('enabled', e.target.checked)} /><span>Show on the sign-in page</span></label>
        </fieldset>

        <fieldset>
          <legend>Multi-factor sign-in</legend>
          <label className="check"><input type="checkbox" checked={p.requireMfa} onChange={(e) => set('requireMfa', e.target.checked)} />
            <span><strong>Require it</strong>: refuse sign-in unless the provider's ID token says more than one factor was used</span></label>
          {p.requireMfa && (
            <div className="row">
              <label>amr values that count<input value={p.mfaAmr.join(' ')} onChange={(e) => set('mfaAmr', e.target.value.split(/\s+/).filter(Boolean))} /></label>
              <label>Or acr values (also requested from the provider)<input value={p.acrValues} onChange={(e) => set('acrValues', e.target.value)} placeholder="optional" /></label>
            </div>
          )}
        </fieldset>

        <fieldset>
          <legend>Roles from groups</legend>
          <label>Claim with the groups or roles<input value={p.groupsClaim} onChange={(e) => set('groupsClaim', e.target.value)} /></label>
          {p.roleMappings.map((m, i) => (
            <div className="row" key={i}>
              <label>Group<input value={m.group} onChange={(e) => set('roleMappings', p.roleMappings.map((x, j) => j === i ? { ...x, group: e.target.value } : x))} /></label>
              <label>Roles
                <select multiple value={m.roles} onChange={(e) => set('roleMappings', p.roleMappings.map((x, j) => j === i ? { ...x, roles: [...e.target.selectedOptions].map((o) => o.value) } : x))}>
                  {roles.map((r) => <option key={r.key} value={r.key}>{r.name}</option>)}
                </select>
              </label>
              <button type="button" className="btn small ghost danger" onClick={() => set('roleMappings', p.roleMappings.filter((_, j) => j !== i))}>Remove</button>
            </div>
          ))}
          <div><button type="button" className="btn small" onClick={() => set('roleMappings', [...p.roleMappings, { group: '', roles: ['viewer'] }])}>＋ Map a group</button></div>
          {p.roleMappings.length > 0 && (
            <>
              <label className="check"><input type="checkbox" checked={p.syncRoles} onChange={(e) => set('syncRoles', e.target.checked)} />
                <span>Update roles at every sign-in (otherwise only when the account is created). The last administrator always keeps their role.</span></label>
              <label>People in none of these groups
                <select value={p.unmappedAction} onChange={(e) => set('unmappedAction', e.target.value as Provider['unmappedAction'])}>
                  <option value="default">Get the default role</option>
                  <option value="deny">Cannot sign in</option>
                </select>
              </label>
            </>
          )}
        </fieldset>

        <fieldset>
          <legend>New people</legend>
          <label className="check"><input type="checkbox" checked={p.autoProvision} onChange={(e) => set('autoProvision', e.target.checked)} />
            <span>Create an account the first time someone signs in (otherwise add them under Users first)</span></label>
          <label>Default role
            <select value={p.defaultRole} onChange={(e) => set('defaultRole', e.target.value)}>
              {roles.map((r) => <option key={r.key} value={r.key}>{r.name}</option>)}
            </select>
          </label>
        </fieldset>

        <div className="modal-foot">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button className="btn primary">Save</button>
        </div>
      </form>
    </Modal>
  )
}

interface ScimState { enabled: boolean; baseUrl: string; tokenCreatedAt?: string; lastUsedAt?: string; users: number; groups: number }

// Provisioning: SCIM 2.0 for one identity provider. The provider creates,
// updates and removes accounts and keeps groups; the token is shown once.
function Provisioning({ provider, onError }: { provider: Provider; onError: (e: string | null) => void }) {
  const [st, setSt] = useState<ScimState | null>(null)
  const [token, setToken] = useState<string | null>(null)
  const [copied, setCopied] = useState('')
  const load = useCallback(() => {
    get<ScimState>(`/api/identity-providers/${provider.id}/scim`).then(setSt).catch((e) => onError(e.message))
  }, [provider.id, onError])
  useEffect(load, [load])
  if (!st) return null
  const day = (s?: string) => (s ? new Date(s).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }) : '')

  async function makeToken() {
    if (st?.enabled && !confirm(`Make a new SCIM token for ${provider.name}? The current one stops working at once, so update it at the provider straight away.`)) return
    try {
      const r = await post<{ token: string }>(`/api/identity-providers/${provider.id}/scim/token`)
      setToken(r.token)
      load()
    } catch (e: any) { onError(e.message) }
  }
  async function turnOff() {
    if (!confirm(`Turn SCIM off for ${provider.name}? Its token stops working. Accounts it provisioned stay as they are.`)) return
    try { await del(`/api/identity-providers/${provider.id}/scim`); load() } catch (e: any) { onError(e.message) }
  }
  const copy = (what: string, v: string) => { navigator.clipboard?.writeText(v); setCopied(what) }

  return (
    <div className="provisioning">
      <h3>Provisioning (SCIM)</h3>
      {st.enabled ? (
        <>
          <p className="small">
            {provider.name} creates, updates and removes accounts here, and keeps its groups{provider.roleMappings.length > 0 ? ', which give roles through the mapping above' : ''}.
            Disabling someone at the provider signs them out of Taisclann and revokes their API tokens at once.
          </p>
          <dl className="facts">
            <div><dt>SCIM address</dt><dd><code>{st.baseUrl}</code> <button className="btn small ghost" onClick={() => copy('url', st.baseUrl)}>{copied === 'url' ? 'Copied' : 'Copy'}</button></dd></div>
            <div><dt>Token</dt><dd>Made {day(st.tokenCreatedAt)}</dd></div>
            <div><dt>Last used</dt><dd>{st.lastUsedAt ? day(st.lastUsedAt) : 'Not yet'}</dd></div>
            <div><dt>Provisioned</dt><dd>{st.users} {st.users === 1 ? 'account' : 'accounts'}, {st.groups} {st.groups === 1 ? 'group' : 'groups'}</dd></div>
          </dl>
          <div className="row" style={{ marginTop: 8 }}>
            <button className="btn small" onClick={makeToken}>New token</button>
            <button className="btn small ghost danger" onClick={turnOff}>Turn off</button>
          </div>
        </>
      ) : (
        <div className="row" style={{ alignItems: 'center', gap: 12 }}>
          <p className="small muted" style={{ margin: 0, flex: 1 }}>
            Let {provider.name} create and remove accounts and keep groups, so leavers lose access as soon as they are disabled there.
          </p>
          <button className="btn small" onClick={makeToken}>Turn on SCIM</button>
        </div>
      )}
      {token && (
        <Modal title={`SCIM for ${provider.name}`} onClose={() => { setToken(null); setCopied('') }}>
          <p>Give {provider.name} these two values. The token is shown only now.</p>
          <label>Tenant URL (SCIM address)<pre className="code" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{st.baseUrl}</pre></label>
          <label>Secret token<pre className="code" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{token}</pre></label>
          <div className="modal-foot">
            <button className="btn" onClick={() => copy('token', token)}>{copied === 'token' ? 'Copied' : 'Copy token'}</button>
            <button className="btn primary" onClick={() => { setToken(null); setCopied('') }}>Done</button>
          </div>
        </Modal>
      )}
    </div>
  )
}
