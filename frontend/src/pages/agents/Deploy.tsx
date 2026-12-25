import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { get, post } from '../../api'
import { timeAgo } from '../../context'
import { ErrorNote, Modal } from '../../components/ui'
import { sealSecret } from '../../seal'
import type { Collector } from '../admin/Collectors'
import { InstallSteps } from './Probes'
import { loadGroups, type Deployment, type Group, type ProbeList } from './shared'

interface Doc { id: string; data: Record<string, any> }

const TARGET_STATUS: Record<string, string> = { pending: '', running: 'warn', succeeded: 'good', failed: 'bad' }

function DeploymentDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const [d, setD] = useState<Deployment | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    let stop = false
    const load = () => get<Deployment>(`/api/deployments/${id}`).then((x) => { if (!stop) setD(x) }).catch((e) => setError(e.message))
    load()
    const t = setInterval(load, 3000)
    return () => { stop = true; clearInterval(t) }
  }, [id])
  const forget = async (host: string) => {
    try { await post('/api/host-keys/forget', { host, port: d?.port }); alert(`${host}'s recorded host key is forgotten; the next deployment records its new one.`) } catch (e: any) { setError(e.message) }
  }
  return (
    <Modal title="Deployment" onClose={onClose} wide>
      <ErrorNote error={error} />
      {!d ? <p className="muted">Loading…</p> : (
        <>
          <p>
            <strong>{d.status === 'queued' ? 'Waiting for the collector' : d.status[0].toUpperCase() + d.status.slice(1)}</strong>{' '}
            <span className="muted">· {d.counts?.succeeded ?? 0} installed, {d.counts?.failed ?? 0} failed, {(d.counts?.pending ?? 0) + (d.counts?.running ?? 0)} to go · via {d.collectorName} as {d.user}{d.sudo && d.user !== 'root' ? ' with sudo' : ''} · started by {d.createdBy} {timeAgo(d.createdAt)}</span>
          </p>
          {['queued', 'running', 'draft'].includes(d.status) && (
            <button className="btn small danger" onClick={() => post(`/api/deployments/${d.id}/cancel`, {}).catch((e) => setError(e.message))}>Cancel the rest</button>
          )}
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Server</th><th>Result</th><th>Details</th></tr></thead>
              <tbody>
                {(d.targets ?? []).map((t) => (
                  <tr key={t.host}>
                    <td><strong>{t.host}</strong>{t.os && <div className="muted small">{t.os}</div>}</td>
                    <td><span className={'status-pill ' + TARGET_STATUS[t.status]}>{t.status === 'succeeded' ? 'Installed' : t.status[0].toUpperCase() + t.status.slice(1)}</span></td>
                    <td className="small">
                      {t.detail && <pre className="code small-pre">{t.detail}</pre>}
                      {t.hostKey && <div className="muted">host key {t.hostKey}</div>}
                      {t.detail?.includes('host key') && <button className="link small" onClick={() => forget(t.host)}>Forget the recorded host key</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="muted small">Installed servers appear under Probes when they report, and their hosts wait in the review queue.</p>
        </>
      )}
    </Modal>
  )
}

function PushForm({ collectors, groups, onStarted }: { collectors: Collector[]; groups: Group[]; onStarted: (id: string) => void }) {
  const joined = collectors.filter((c) => c.sealingKey && c.status !== 'disabled')
  const [collectorId, setCollectorId] = useState(joined[0]?.id ?? '')
  const [hosts, setHosts] = useState('')
  const [ranges, setRanges] = useState('')
  const [picked, setPicked] = useState<Doc[]>([])
  const [search, setSearch] = useState('')
  const [found, setFound] = useState<Doc[]>([])
  const [user, setUser] = useState('')
  const [auth, setAuth] = useState<'password' | 'key'>('password')
  const [password, setPassword] = useState('')
  const [privateKey, setPrivateKey] = useState('')
  const [passphrase, setPassphrase] = useState('')
  const [sudo, setSudo] = useState(true)
  const [port, setPort] = useState(22)
  const [group, setGroup] = useState('default')
  const [url, setUrl] = useState(window.location.origin)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    if (search.trim().length < 2) { setFound([]); return }
    const t = setTimeout(() => get<{ items: Doc[] }>('/api/fs/server?limit=20&q=' + encodeURIComponent(search)).then((r) => setFound(r.items)).catch(() => {}), 250)
    return () => clearTimeout(t)
  }, [search])
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const r = await post<{ deployment: Deployment; sealingKey: string }>('/api/deployments', {
        collectorId, port, user, auth, sudo, group, url,
        hosts: [hosts], ranges: ranges.split(/[\s,]+/).filter(Boolean), factSheets: picked.map((p) => p.id) })
      const id = r.deployment.id
      const secrets: Record<string, unknown> = {}
      if (auth === 'password') secrets.password = await sealSecret(r.sealingKey, `deploy:${id}/password`, password)
      else {
        secrets.privateKey = await sealSecret(r.sealingKey, `deploy:${id}/privateKey`, privateKey)
        if (passphrase) secrets.passphrase = await sealSecret(r.sealingKey, `deploy:${id}/passphrase`, passphrase)
        if (password) secrets.password = await sealSecret(r.sealingKey, `deploy:${id}/password`, password)
      }
      await post(`/api/deployments/${id}/start`, { secrets })
      setPassword(''); setPrivateKey(''); setPassphrase('')
      onStarted(id)
    } catch (err: any) { setError(err.message) } finally { setBusy(false) }
  }
  if (joined.length === 0) {
    return <div className="empty"><h3>No collector yet</h3><p>Deploying over SSH runs from a collector inside the servers' network. <Link to="/agents/collectors">Add a collector</Link> first, or use a package below.</p></div>
  }
  return (
    <form onSubmit={submit} className="form-col deploy-form">
      <ErrorNote error={error} />
      <label>Collector that can reach the servers
        <select value={collectorId} onChange={(e) => setCollectorId(e.target.value)}>
          {joined.map((c) => <option key={c.id} value={c.id}>{c.name}{c.zone ? ` (${c.zone})` : ''}{c.status !== 'online' ? ' · offline' : ''}</option>)}
        </select>
      </label>
      <fieldset className="checks">
        <legend>Servers</legend>
        <label>Names or addresses, one per line or separated by commas
          <textarea rows={3} value={hosts} onChange={(e) => setHosts(e.target.value)} placeholder={'web01.corp.example.org\n10.20.1.15'} />
        </label>
        <label>IP ranges (up to /22 each)<input value={ranges} onChange={(e) => setRanges(e.target.value)} placeholder="10.20.1.0/24" /></label>
        <label>Servers in the register<input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search by name" /></label>
        {found.length > 0 && (
          <ul className="plain-list pick-list">
            {found.filter((f) => !picked.some((p) => p.id === f.id)).map((f) => (
              <li key={f.id}><button type="button" className="link" onClick={() => setPicked([...picked, f])}>＋ {f.data.name}</button> <span className="muted small">{f.data.ipAddress} {f.data.os}</span></li>
            ))}
          </ul>
        )}
        {picked.length > 0 && <p className="small">{picked.map((p) => <span key={p.id} className="chip">{p.data.name} <button type="button" className="link" aria-label={`Remove ${p.data.name}`} onClick={() => setPicked(picked.filter((x) => x.id !== p.id))}>×</button></span>)}</p>}
      </fieldset>
      <fieldset className="checks">
        <legend>Sign in over SSH</legend>
        <div className="row wrap">
          <label className="grow">Account<input value={user} onChange={(e) => setUser(e.target.value)} required placeholder="deploy" autoComplete="off" /></label>
          <label>Port<input type="number" min={1} max={65535} value={port} onChange={(e) => setPort(+e.target.value)} /></label>
        </div>
        <div className="seg" role="radiogroup" aria-label="How to sign in">
          <label className="check"><input type="radio" checked={auth === 'password'} onChange={() => setAuth('password')} /> With a password</label>
          <label className="check"><input type="radio" checked={auth === 'key'} onChange={() => setAuth('key')} /> With a private key</label>
        </div>
        {auth === 'password'
          ? <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required autoComplete="new-password" /></label>
          : <>
            <label>Private key (OpenSSH or PEM)<textarea rows={4} value={privateKey} onChange={(e) => setPrivateKey(e.target.value)} required placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" spellCheck={false} /></label>
            <label>Key passphrase, if it has one<input type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} autoComplete="new-password" /></label>
            <label>Password for sudo, if it asks for one<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" /></label>
          </>}
        <label className="check"><input type="checkbox" checked={sudo} onChange={(e) => setSudo(e.target.checked)} /> Use sudo (when the account is not root)</label>
        <p className="muted small">
          What you type here is sealed in your browser to this collector, so only it can read it; Taisclann never sees it, and the collector forgets it
          when the deployment ends. Windows servers need OpenSSH Server; for WinRM, use the PowerShell remoting package below.
        </p>
      </fieldset>
      <div className="row wrap">
        <label className="grow">Group the servers join
          <select value={group} onChange={(e) => setGroup(e.target.value)}>{groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}</select>
        </label>
        <label className="grow">Taisclann's address as the servers reach it<input value={url} onChange={(e) => setUrl(e.target.value.replace(/\/+$/, ''))} /></label>
      </div>
      <div className="modal-foot"><button className="btn primary" type="submit" disabled={busy}>{busy ? 'Starting…' : 'Deploy'}</button></div>
    </form>
  )
}

export default function Deploy() {
  const [params, setParams] = useSearchParams()
  const [collectors, setCollectors] = useState<Collector[] | null>(null)
  const [groups, setGroups] = useState<Group[]>([])
  const [deps, setDeps] = useState<Deployment[]>([])
  const [probes, setProbes] = useState<ProbeList | null>(null)
  const [keyCode, setKeyCode] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const load = useCallback(() => {
    get<{ items: Collector[] }>('/api/collectors').then((r) => setCollectors(r.items)).catch((e) => setError(e.message))
    loadGroups().then((r) => setGroups(r.groups)).catch(() => {})
    get<{ items: Deployment[] }>('/api/deployments').then((r) => setDeps(r.items)).catch(() => {})
    get<ProbeList>('/api/probes').then(setProbes).catch(() => {})
  }, [])
  useEffect(load, [load])
  useEffect(() => { const t = setInterval(load, 10000); return () => clearInterval(t) }, [load])
  const open = params.get('d')
  const show = (id: string | null) => { const p = new URLSearchParams(params); if (id) p.set('d', id); else p.delete('d'); setParams(p, { replace: true }) }
  const [pkgGroup, setPkgGroup] = useState('default')
  const makePackages = async () => {
    try {
      const r = await post<{ code: string }>('/api/probe-keys', { name: 'Packages ' + new Date().toISOString().slice(0, 10), group: pkgGroup, days: 30 })
      setKeyCode(r.code)
      load()
    } catch (e: any) { setError(e.message) }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Deploy probes</h1>
          <p className="muted">Push the probe to servers over SSH from a collector in their network, or download a package for the tools you already use.</p>
        </div>
      </div>
      <ErrorNote error={error} />
      <div className="grid2">
        <section className="card">
          <h2 className="section-title">Push over SSH</h2>
          {collectors === null ? <p className="muted">Loading…</p> : <PushForm collectors={collectors} groups={groups} onStarted={(id) => { show(id); load() }} />}
        </section>
        <section className="card">
          <h2 className="section-title">Packages</h2>
          <p>For Ansible, Microsoft Intune, Configuration Manager, a Group Policy startup script, or PowerShell remoting (WinRM) with your own Windows sign-in.</p>
          <label>Group the servers join
            <select value={pkgGroup} onChange={(e) => setPkgGroup(e.target.value)}>{groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}</select>
          </label>
          <p className="muted small">This makes a new enrolment key, valid for 30 days, and builds its code into each package.</p>
          <button className="btn primary" onClick={makePackages}>Make packages</button>
        </section>
      </div>
      <section className="card">
        <h2 className="section-title">Deployments</h2>
        {deps.length === 0 ? <p className="muted">None yet.</p> : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Started</th><th>Status</th><th>Servers</th><th>Collector and account</th><th></th></tr></thead>
              <tbody>
                {deps.map((d) => (
                  <tr key={d.id}>
                    <td>{new Date(d.createdAt).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })}<div className="muted small">{d.createdBy}</div></td>
                    <td>{d.status}</td>
                    <td className="small">{d.counts?.succeeded ?? 0} installed, {d.counts?.failed ?? 0} failed{((d.counts?.pending ?? 0) + (d.counts?.running ?? 0)) > 0 && <>, {(d.counts?.pending ?? 0) + (d.counts?.running ?? 0)} to go</>}</td>
                    <td className="small">{d.collectorName} · {d.user}{d.sudo ? ' (sudo)' : ''}</td>
                    <td className="right"><button className="btn small ghost" onClick={() => show(d.id)}>Details</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      {open && <DeploymentDetail id={open} onClose={() => { show(null); load() }} />}
      {keyCode && (
        <Modal title="Packages" onClose={() => setKeyCode(null)} wide>
          <InstallSteps code={keyCode} curlPin={probes?.curlPin ?? ''} downloads={probes?.downloads ?? []} />
        </Modal>
      )}
    </div>
  )
}
