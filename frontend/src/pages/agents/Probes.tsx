import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { del, get, post } from '../../api'
import { timeAgo, useApp } from '../../context'
import { ErrorNote, Modal } from '../../components/ui'
import { day, loadGroups, PROBE_STATUS, saveText, type Download, type Group, type ProbeList } from './shared'

const KEY_STATE: Record<string, string> = { active: 'good', revoked: '', expired: '', 'used up': 'warn' }

function useCopy() {
  const [copied, setCopied] = useState('')
  const copy = (what: string, text: string) => { void navigator.clipboard?.writeText(text); setCopied(what); setTimeout(() => setCopied(''), 1500) }
  return { copied, copy }
}

interface PackageFile { name: string; label: string; content: string }

/** How to install the probe with a new code, shown once, with packages to download. */
export function InstallSteps({ code, curlPin, downloads }: { code: string; curlPin: string; downloads: Download[] }) {
  const [os, setOs] = useState<'unix' | 'windows' | 'managed'>('unix')
  const [url, setUrl] = useState(window.location.origin)
  const [packages, setPackages] = useState<{ placeholder: string; files: PackageFile[] } | null>(null)
  const { copied, copy } = useCopy()
  useEffect(() => {
    if (os !== 'managed') return
    get<{ placeholder: string; files: PackageFile[] }>('/api/probe/packages?url=' + encodeURIComponent(url)).then(setPackages).catch(() => setPackages(null))
  }, [os, url])
  const pin = curlPin ? ` -k --pinnedpubkey '${curlPin}'` : ''
  const unix = `curl -fsS${pin} ${url}/api/probe/install.sh | sudo TAISCLANN_PROBE_CODE='${code}' sh`
  const win = `.\\taisclann-probe.exe install --url ${url} --code '${code}'`
  const winDownloads = downloads.filter((d) => d.os === 'windows')
  return (
    <div className="join-steps">
      <div className="seg" role="radiogroup" aria-label="Where will the probe run?">
        <label className="check"><input type="radio" checked={os === 'unix'} onChange={() => setOs('unix')} /> A Linux or macOS server</label>
        <label className="check"><input type="radio" checked={os === 'windows'} onChange={() => setOs('windows')} /> A Windows server</label>
        <label className="check"><input type="radio" checked={os === 'managed'} onChange={() => setOs('managed')} /> Many servers: Ansible, Intune, Configuration Manager, Group Policy or PowerShell remoting</label>
      </div>
      <label className="small">Taisclann's address as the servers reach it
        <input value={url} onChange={(e) => setUrl(e.target.value.replace(/\/+$/, ''))} />
      </label>
      <ol>
        {os === 'unix' && (
          <li>
            On the server, run this. It downloads the probe from Taisclann{curlPin ? ', trusting only Taisclann\'s own certificate,' : ''} installs it and reports once:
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
              In PowerShell as an administrator, in that folder, run this. It installs the probe as a scheduled task that runs as SYSTEM, and reports once:
              <pre className="code">{win}</pre>
              <button className="btn small" onClick={() => copy('win', win)}>{copied === 'win' ? 'Copied' : 'Copy command'}</button>
            </li>
          </>
        )}
        {os === 'managed' && (
          <li>
            Download a package with this code built in. Each is safe to run again: enrolled servers are left alone.
            {!packages ? <p className="muted">Loading…</p> : (
              <ul className="plain-list packages">
                {packages.files.map((f) => (
                  <li key={f.name}>
                    <button className="btn small" onClick={() => saveText(f.name, f.content.split(packages.placeholder).join(code))}>Download {f.name}</button>
                    <span className="muted small"> {f.label}</span>
                  </li>
                ))}
              </ul>
            )}
            <p className="muted small">
              The Ansible playbook reads the code from a vault variable, <code>taisclann_probe_code</code>, and checks each download against its SHA-256.
              The remoting script uses your own Windows sign-in, so Taisclann never sees it.
            </p>
          </li>
        )}
        <li>
          The enrolment code. Keep it like a password: anyone with it can enrol servers until it expires. It is not shown again:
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

function NewKeyForm({ groups, onCreated }: { groups: Group[]; onCreated: (code: string, curlPin: string) => void }) {
  const [name, setName] = useState('')
  const [group, setGroup] = useState('default')
  const [source, setSource] = useState('probes')
  const [days, setDays] = useState(30)
  const [maxHosts, setMaxHosts] = useState(0)
  const [error, setError] = useState<string | null>(null)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    try {
      const r = await post<{ code: string; curlPin: string }>('/api/probe-keys', { name, source, days, maxHosts, group })
      onCreated(r.code, r.curlPin)
    } catch (err: any) { setError(err.message) }
  }
  return (
    <form onSubmit={submit} className="form-col">
      <ErrorNote error={error} />
      <label>Name<input value={name} onChange={(e) => setName(e.target.value)} placeholder="London data centre servers" required autoFocus /></label>
      <label>Group the servers join
        <select value={group} onChange={(e) => setGroup(e.target.value)}>
          {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
        </select>
      </label>
      <label>Source in the review queue<input value={source} onChange={(e) => setSource(e.target.value.toLowerCase())} pattern="[a-z][a-z0-9_\-]{1,40}" /></label>
      <p className="muted small">Servers that share a source can be linked to each other: one that connects to another depends on it.</p>
      <label>Valid for (days)<input type="number" min={1} max={365} value={days} onChange={(e) => setDays(+e.target.value)} /></label>
      <label>Most servers it may enrol (0 for no limit)<input type="number" min={0} value={maxHosts} onChange={(e) => setMaxHosts(+e.target.value)} /></label>
      <div className="modal-foot"><button className="btn primary" type="submit">Create and get the code</button></div>
    </form>
  )
}

export default function Probes() {
  const { can } = useApp()
  const [params, setParams] = useSearchParams()
  const [data, setData] = useState<ProbeList | null>(null)
  const [groups, setGroups] = useState<Group[]>([])
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)
  const [created, setCreated] = useState<{ code: string; curlPin: string } | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [moveTo, setMoveTo] = useState('')
  const load = useCallback(() => {
    get<ProbeList>('/api/probes').then(setData).catch((e) => setError(e.message))
    loadGroups().then((r) => setGroups(r.groups)).catch(() => {})
  }, [])
  useEffect(load, [load])
  useEffect(() => { const t = setInterval(load, 15000); return () => clearInterval(t) }, [load])
  const manage = can('collectors:manage')
  const groupFilter = params.get('group') ?? ''
  const statusFilter = params.get('status') ?? ''
  const all = data?.probes ?? []
  const probes = useMemo(() => all.filter((p) => (!groupFilter || p.group === groupFilter) && (!statusFilter || p.status === statusFilter)), [all, groupFilter, statusFilter])
  const keys = data?.keys ?? []
  const sources = Array.from(new Set(all.map((p) => p.source)))
  const groupName = (id: string) => groups.find((g) => g.id === id)?.name ?? id
  const setFilter = (k: string, v: string) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); setParams(p, { replace: true }) }
  const toggle = (id: string) => setSelected((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n })
  const allChosen = probes.length > 0 && probes.every((p) => selected.has(p.id))

  const act = async (action: string, extra: Record<string, unknown> = {}, ids = [...selected]) => {
    try {
      const r = await post<{ done: number; skipped: string[] }>('/api/probes/actions', { ids, action, ...extra })
      const what: Record<string, string> = {
        run: 'will report on their next check, within 15 minutes', uninstall: 'will remove themselves on their next check', cancel: 'have no commands waiting',
        group: 'moved', disable: 'disabled', enable: 'enabled' }
      setNotice(`${r.done} ${r.done === 1 ? 'probe' : 'probes'} ${what[action] ?? 'changed'}.` + (r.skipped.length ? ` Skipped: ${r.skipped.join(', ')}.` : ''))
      setSelected(new Set())
      load()
    } catch (e: any) { setError(e.message) }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Probes</h1>
          <p className="muted">
            Probes check in every 15 minutes for their group's settings and any commands, and report as often as their group says.
            They run on Linux, Windows and macOS.
          </p>
        </div>
        {manage && (
          <div className="row">
            <Link className="btn" to="/agents/deploy">Deploy over SSH</Link>
            <button className="btn primary" onClick={() => setAdding(true)}>＋ New enrolment key</button>
          </div>
        )}
      </div>
      <ErrorNote error={error} />
      {notice && <p className="notice" role="status">{notice}</p>}

      <section className="card">
        <div className="row wrap filters">
          <h2 className="section-title grow">Servers</h2>
          <label className="inline small">Group
            <select value={groupFilter} onChange={(e) => setFilter('group', e.target.value)}>
              <option value="">All</option>
              {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
            </select>
          </label>
          <label className="inline small">Status
            <select value={statusFilter} onChange={(e) => setFilter('status', e.target.value)}>
              <option value="">All</option>
              {Object.entries(PROBE_STATUS).map(([k, [, l]]) => <option key={k} value={k}>{l}</option>)}
            </select>
          </label>
        </div>
        {manage && selected.size > 0 && (
          <div className="bulk-bar" role="toolbar" aria-label="Actions on the chosen probes">
            <strong>{selected.size} chosen</strong>
            <button className="btn small" onClick={() => act('run')}>Report now</button>
            <label className="inline small">Move to
              <select value={moveTo} onChange={(e) => { setMoveTo(e.target.value); if (e.target.value) void act('group', { group: e.target.value }); setMoveTo('') }}>
                <option value="">a group…</option>
                {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
              </select>
            </label>
            <button className="btn small" onClick={() => act('disable')}>Disable</button>
            <button className="btn small" onClick={() => act('enable')}>Enable</button>
            <button className="btn small" onClick={() => act('cancel')}>Cancel waiting commands</button>
            <button className="btn small danger" onClick={() => confirm(`Remove the probe from ${selected.size} ${selected.size === 1 ? 'server' : 'servers'}? Each uninstalls itself on its next check. What it reported stays.`) && act('uninstall')}>Remove from servers</button>
          </div>
        )}
        {probes.length === 0 ? (
          <div className="empty"><h3>{all.length ? 'No probes match' : 'No probes yet'}</h3><p>{all.length ? 'Change the filters.' : 'Deploy them over SSH, or make an enrolment key and run the command it gives.'}</p></div>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr>
                {manage && <th><input type="checkbox" aria-label="Choose every probe shown" checked={allChosen} onChange={() => setSelected(allChosen ? new Set() : new Set(probes.map((p) => p.id)))} /></th>}
                <th>Server</th><th>Status</th><th>Group</th><th>Operating system</th><th>Last report</th><th>Probe</th><th></th>
              </tr></thead>
              <tbody>
                {probes.map((p) => {
                  const [cls, label] = PROBE_STATUS[p.status] ?? ['', p.status]
                  const r = p.lastResult
                  const name = p.hostname ?? p.hostId
                  const outdated = p.version && data?.serverVersion && p.version !== data.serverVersion
                  return (
                    <tr key={p.id}>
                      {manage && <td><input type="checkbox" aria-label={`Choose ${name}`} checked={selected.has(p.id)} onChange={() => toggle(p.id)} /></td>}
                      <td><strong>{name}</strong>{p.ipAddress && <div className="muted small">{p.ipAddress}</div>}</td>
                      <td>
                        <span className={'status-pill ' + cls}>{label}</span>
                        {p.lastCheck && <div className="muted small">checked in {timeAgo(p.lastCheck)}</div>}
                        {p.commands.length > 0 && <div className="small warn-text">waiting: {p.commands.map((c) => c.kind === 'run' ? 'report now' : c.kind === 'uninstall' ? 'remove' : c.kind).join(', ')}</div>}
                      </td>
                      <td className="small"><Link to={`/agents/probes?group=${p.group}`}>{groupName(p.group)}</Link></td>
                      <td className="small">{[p.os, p.osVersion].filter(Boolean).join(' ') || '—'}</td>
                      <td className="small">
                        {p.lastSeen ? <>{timeAgo(p.lastSeen)}</> : <span className="muted">not yet</span>}
                        {r && <div className="muted">{r.new} new, {r.updated} updated{r.missing > 0 && <>, {r.missing} gone</>}{r.errors > 0 && <>, <span className="bad-text">{r.errors} errors</span></>}</div>}
                        {((p.warnings?.length ?? 0) > 0 || p.history.length > 0) && (
                          <div>
                            <button className="link small" onClick={() => setOpen(open === p.id ? null : p.id)} aria-expanded={open === p.id}>
                              {open === p.id ? 'Hide details' : 'Details'}
                            </button>
                            {open === p.id && (
                              <ul className="small notes">
                                {(p.warnings ?? []).map((w, i) => <li key={'w' + i}>{w}</li>)}
                                {p.history.map((h) => <li key={h.id}>{h.kind === 'run' ? 'Report now' : h.kind === 'uninstall' ? 'Remove' : h.kind}: {h.status}{h.detail ? ` (${h.detail})` : ''}, {timeAgo(h.doneAt ?? h.at)}{h.by ? `, asked by ${h.by}` : ''}</li>)}
                              </ul>
                            )}
                          </div>
                        )}
                      </td>
                      <td className="small">
                        <span className={outdated ? 'warn-text' : ''}>{p.version ?? '—'}</span>
                        {p.updateOffered && outdated && <div className="muted">updating to {p.updateOffered}</div>}
                        <div className="muted">{p.platform}{p.keyChangedAt && <> · re-enrolled {day(p.keyChangedAt)}</>}</div>
                      </td>
                      <td className="right nowrap">
                        {manage && p.status !== 'removed' && p.status !== 'disabled' && <button className="btn small ghost" onClick={() => act('run', {}, [p.id])}>Report now</button>}
                        {manage && <button className="btn small ghost danger" onClick={() => confirm(`Forget the probe on ${name}? This does not uninstall it (use Remove from servers for that); it will have to enrol again to report.`) && del(`/api/probes/${p.id}`).then(load, (e) => setError(e.message))}>Forget</button>}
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
              <thead><tr><th>Key</th><th>State</th><th>Servers</th><th>Expires</th><th></th></tr></thead>
              <tbody>
                {keys.map((k) => (
                  <tr key={k.id}>
                    <td><strong>{k.name}</strong><div className="muted small">{groupName(k.group)} · source {k.source} · made {day(k.createdAt)}</div></td>
                    <td><span className={'status-pill ' + (KEY_STATE[k.state] ?? '')}>{k.state[0].toUpperCase() + k.state.slice(1)}</span></td>
                    <td className="small">{k.used}{k.maxHosts > 0 ? ` of ${k.maxHosts}` : ''}{k.lastUsed && <div className="muted">last {timeAgo(k.lastUsed)}</div>}</td>
                    <td className="small">{day(k.expiresAt)}</td>
                    <td className="right">{manage && k.state === 'active' && (
                      <button className="btn small ghost danger" onClick={() => confirm(`Revoke ${k.name}? Servers already enrolled keep reporting; no new server can enrol with it.`) && post(`/api/probe-keys/${k.id}/revoke`, {}).then(load, (e) => setError(e.message))}>Revoke</button>
                    )}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="muted small">Revoking a key stops new enrolments only. To cut a server off, disable its probe; to take the probe off the server, remove it.</p>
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
          <NewKeyForm groups={groups} onCreated={(code, curlPin) => { setAdding(false); setCreated({ code, curlPin }); load() }} />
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
