import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { del, get, post, put } from '../../api'
import { timeAgo, useApp } from '../../context'
import { ErrorNote, Modal } from '../../components/ui'

interface Probe {
  id: string
  hostname?: string
  hostId: string
  status: 'enrolled' | 'reporting' | 'silent' | 'disabled'
  os?: string
  osVersion?: string
  ipAddress?: string
  version?: string
  source: string
  keyName?: string
  enrolledAt?: string
  lastSeen?: string
  keyChangedAt?: string
  lastResult?: { new: number; updated: number; unchanged: number; missing: number; relations: number; errors: number }
  warnings?: string[]
}

interface EnrolKey {
  id: string
  name: string
  source: string
  state: 'active' | 'revoked' | 'expired' | 'used up'
  expiresAt: string
  maxHosts: number
  used: number
  createdAt: string
  lastUsed?: string
}

interface Download { os: string; arch: string; label: string; size: number; path: string }

interface ProbeList { probes: Probe[]; keys: EnrolKey[]; pinned: boolean; downloads: Download[] }

const STATUS: Record<string, [string, string]> = {
  enrolled: ['warn', 'Enrolled, not reported yet'],
  reporting: ['good', 'Reporting'],
  silent: ['bad', 'Silent for over a day'],
  disabled: ['', 'Disabled'],
}

const KEY_STATE: Record<string, string> = { active: 'good', revoked: '', expired: '', 'used up': 'warn' }

const day = (iso?: string) => iso ? new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : '—'

function useCopy() {
  const [copied, setCopied] = useState('')
  const copy = (what: string, text: string) => { void navigator.clipboard?.writeText(text); setCopied(what); setTimeout(() => setCopied(''), 1500) }
  return { copied, copy }
}

/** How to install the probe with a new code, shown once. */
function InstallSteps({ code, curlPin, downloads }: { code: string; curlPin: string; downloads: Download[] }) {
  const [os, setOs] = useState<'unix' | 'windows' | 'managed'>('unix')
  const [url, setUrl] = useState(window.location.origin)
  const { copied, copy } = useCopy()
  const pin = curlPin ? ` -k --pinnedpubkey '${curlPin}'` : ''
  const unix = `curl -fsS${pin} ${url}/api/probe/install.sh | sudo TAISCLANN_PROBE_CODE='${code}' sh`
  const win = `.\\taisclann-probe.exe install --url ${url} --code '${code}'`
  const managed = `taisclann-probe install --url ${url} --code-file /path/to/enrolment-code --every 6h`
  const winDownloads = downloads.filter((d) => d.os === 'windows')
  return (
    <div className="join-steps">
      <div className="seg" role="radiogroup" aria-label="Where will the probe run?">
        <label className="check"><input type="radio" checked={os === 'unix'} onChange={() => setOs('unix')} /> Linux or macOS</label>
        <label className="check"><input type="radio" checked={os === 'windows'} onChange={() => setOs('windows')} /> Windows</label>
        <label className="check"><input type="radio" checked={os === 'managed'} onChange={() => setOs('managed')} /> Many servers, with Ansible, Intune or Group Policy</label>
      </div>
      <label className="small">Taisclann's address as the servers reach it
        <input value={url} onChange={(e) => setUrl(e.target.value.replace(/\/+$/, ''))} />
      </label>
      <ol>
        {os === 'unix' && (
          <li>
            On the server, run this. It downloads the probe from Taisclann{curlPin ? ', trusting only Taisclann\'s own certificate,' : ''} installs it, schedules it every six hours and runs it once:
            <pre className="code">{unix}</pre>
            <button className="btn small" onClick={() => copy('unix', unix)}>{copied === 'unix' ? 'Copied' : 'Copy command'}</button>
          </li>
        )}
        {os === 'windows' && (
          <>
            <li>
              Download the probe and copy it to the server:{' '}
              {winDownloads.length === 0 ? <span className="muted">this Taisclann has no Windows build; build one with <code>make probe</code>.</span>
                : winDownloads.map((d, i) => <span key={d.path}>{i > 0 && ' · '}<a href={d.path} download>{d.label}</a></span>)}
            </li>
            <li>
              In PowerShell as an administrator, in the folder you copied it to, run this. It installs the probe as a scheduled task that runs as SYSTEM every six hours, and runs it once:
              <pre className="code">{win}</pre>
              <button className="btn small" onClick={() => copy('win', win)}>{copied === 'win' ? 'Copied' : 'Copy command'}</button>
            </li>
          </>
        )}
        {os === 'managed' && (
          <li>
            Put the code below in a file only administrators can read, ship the probe for each platform (download it below), and run this on each server:
            <pre className="code">{managed}</pre>
            <button className="btn small" onClick={() => copy('managed', managed)}>{copied === 'managed' ? 'Copied' : 'Copy command'}</button>
            <p className="muted small">On Windows the same command works with <code>taisclann-probe.exe</code>. Running it again is safe: it re-enrols the host in place.</p>
          </li>
        )}
        <li>
          The enrolment code. Keep it like a password: anyone with it can enrol hosts until it expires. It is not shown again:
          <div className="token-box"><code>{code}</code><button className="btn small" onClick={() => copy('code', code)}>{copied === 'code' ? 'Copied' : 'Copy'}</button></div>
        </li>
      </ol>
      <p className="muted small">
        Each server makes its own key and sends only its own host. The probe only reads: it opens no port and changes nothing.
        What it finds waits in the review queue until someone approves it.
      </p>
    </div>
  )
}

function NewKeyForm({ onCreated }: { onCreated: (code: string, curlPin: string) => void }) {
  const [name, setName] = useState('')
  const [source, setSource] = useState('probes')
  const [days, setDays] = useState(30)
  const [maxHosts, setMaxHosts] = useState(0)
  const [error, setError] = useState<string | null>(null)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    try {
      const r = await post<{ code: string; curlPin: string }>('/api/probe-keys', { name, source, days, maxHosts })
      onCreated(r.code, r.curlPin)
    } catch (err: any) { setError(err.message) }
  }
  return (
    <form onSubmit={submit} className="form-col">
      <ErrorNote error={error} />
      <label>Name<input value={name} onChange={(e) => setName(e.target.value)} placeholder="London data centre servers" required autoFocus /></label>
      <label>Source in the review queue<input value={source} onChange={(e) => setSource(e.target.value.toLowerCase())} pattern="[a-z][a-z0-9_\-]{1,40}" /></label>
      <p className="muted small">Hosts that share a source can be linked to each other: a server that connects to another becomes a dependency on it.</p>
      <label>Valid for (days)<input type="number" min={1} max={365} value={days} onChange={(e) => setDays(+e.target.value)} /></label>
      <label>Most hosts it may enrol (0 for no limit)<input type="number" min={0} value={maxHosts} onChange={(e) => setMaxHosts(+e.target.value)} /></label>
      <div className="modal-foot"><button className="btn primary" type="submit">Create and get the code</button></div>
    </form>
  )
}

export default function Probes() {
  const { can } = useApp()
  const [data, setData] = useState<ProbeList | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)
  const [created, setCreated] = useState<{ code: string; curlPin: string } | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  const load = useCallback(() => { get<ProbeList>('/api/probes').then(setData).catch((e) => setError(e.message)) }, [])
  useEffect(load, [load])
  useEffect(() => { const t = setInterval(load, 20000); return () => clearInterval(t) }, [load])
  const manage = can('collectors:manage')
  const act = async (fn: () => Promise<any>) => { try { await fn(); load() } catch (e: any) { setError(e.message) } }
  const probes = data?.probes ?? []
  const keys = data?.keys ?? []
  const sources = Array.from(new Set(probes.map((p) => p.source)))

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Probes</h1>
          <p className="muted">
            A probe runs on a server and reports what only the server can see: its services, the ports it listens on, the servers it talks to,
            the software installed and its updates. It runs on Linux, Windows and macOS.
          </p>
        </div>
        {manage && <button className="btn primary" onClick={() => setAdding(true)}>＋ New enrolment key</button>}
      </div>
      <ErrorNote error={error} />

      <section className="card">
        <h2 className="section-title">Hosts</h2>
        {probes.length === 0 ? (
          <div className="empty"><h3>No probes yet</h3><p>Make an enrolment key, then run the command it gives on a server.</p></div>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Host</th><th>Status</th><th>Operating system</th><th>Last run</th><th>Probe</th><th></th></tr></thead>
              <tbody>
                {probes.map((p) => {
                  const [cls, label] = STATUS[p.status] ?? ['', p.status]
                  const r = p.lastResult
                  return (
                    <tr key={p.id}>
                      <td><strong>{p.hostname ?? p.hostId}</strong>{p.ipAddress && <div className="muted small">{p.ipAddress}</div>}</td>
                      <td><span className={'status-pill ' + cls}>{label}</span>{p.lastSeen && <div className="muted small">seen {timeAgo(p.lastSeen)}</div>}</td>
                      <td className="small">{[p.os, p.osVersion].filter(Boolean).join(' ') || '—'}</td>
                      <td className="small">
                        {r ? <>{r.new} new, {r.updated} updated{r.missing > 0 && <>, {r.missing} gone</>}{r.errors > 0 && <>, <span className="bad-text">{r.errors} errors</span></>}</> : <span className="muted">not yet</span>}
                        {(p.warnings?.length ?? 0) > 0 && (
                          <div>
                            <button className="link small" onClick={() => setOpen(open === p.id ? null : p.id)} aria-expanded={open === p.id}>
                              {p.warnings!.length} {p.warnings!.length === 1 ? 'note' : 'notes'}
                            </button>
                            {open === p.id && <ul className="small notes">{p.warnings!.map((w, i) => <li key={i}>{w}</li>)}</ul>}
                          </div>
                        )}
                      </td>
                      <td className="small">{p.version ?? '—'}<div className="muted">{p.keyName}{p.keyChangedAt && <> · re-enrolled {day(p.keyChangedAt)}</>}</div></td>
                      <td className="right nowrap">
                        {manage && <button className="btn small ghost" onClick={() => act(() => put(`/api/probes/${p.id}`, { disabled: p.status !== 'disabled' }))}>{p.status === 'disabled' ? 'Enable' : 'Disable'}</button>}
                        {manage && <button className="btn small ghost danger" onClick={() => confirm(`Remove the probe on ${p.hostname ?? p.hostId}? It will have to enrol again to report. What it reported stays.`) && act(() => del(`/api/probes/${p.id}`))}>Remove</button>}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
        {sources.length > 0 && (
          <p className="small">Review what they found: {sources.map((s, i) => <span key={s}>{i > 0 && ', '}<Link to={`/discovery?source=${encodeURIComponent(s)}`}>{s}</Link></span>)}.</p>
        )}
      </section>

      <section className="card">
        <h2 className="section-title">Enrolment keys</h2>
        {keys.length === 0 ? <p className="muted">None yet.</p> : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Key</th><th>State</th><th>Hosts</th><th>Expires</th><th></th></tr></thead>
              <tbody>
                {keys.map((k) => (
                  <tr key={k.id}>
                    <td><strong>{k.name}</strong><div className="muted small">source {k.source} · made {day(k.createdAt)}</div></td>
                    <td><span className={'status-pill ' + (KEY_STATE[k.state] ?? '')}>{k.state[0].toUpperCase() + k.state.slice(1)}</span></td>
                    <td className="small">{k.used}{k.maxHosts > 0 ? ` of ${k.maxHosts}` : ''}{k.lastUsed && <div className="muted">last {timeAgo(k.lastUsed)}</div>}</td>
                    <td className="small">{day(k.expiresAt)}</td>
                    <td className="right">{manage && k.state === 'active' && (
                      <button className="btn small ghost danger" onClick={() => confirm(`Revoke ${k.name}? Hosts already enrolled keep reporting; no new host can enrol with it.`) && act(() => post(`/api/probe-keys/${k.id}/revoke`, {}))}>Revoke</button>
                    )}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="muted small">Revoking a key stops new enrolments only. To cut a host off, disable its probe above.</p>
      </section>

      <section className="card">
        <h2 className="section-title">Downloads</h2>
        {(data?.downloads.length ?? 0) === 0 ? <p className="muted">This Taisclann has no probe builds to hand out. The container image includes them; from source, run <code>make probe</code>.</p> : (
          <ul className="downloads">
            {data!.downloads.map((d) => <li key={d.path}><a href={d.path} download>{d.label}</a> <span className="muted small">{(d.size / 1048576).toFixed(1)} MB</span></li>)}
          </ul>
        )}
        <p className="muted small">See <a href="https://github.com/charlesgibbons/taisclann/blob/main/docs/PROBE.md" target="_blank" rel="noreferrer">the probe guide</a> for what it reads on each system and the permissions it needs.</p>
      </section>

      {adding && (
        <Modal title="New enrolment key" onClose={() => setAdding(false)}>
          <NewKeyForm onCreated={(code, curlPin) => { setAdding(false); setCreated({ code, curlPin }); load() }} />
        </Modal>
      )}
      {created && (
        <Modal title="Install the probe" onClose={() => { setCreated(null); load() }} wide>
          <InstallSteps code={created.code} curlPin={created.curlPin} downloads={data?.downloads ?? []} />
        </Modal>
      )}
    </div>
  )
}
