import { useCallback, useEffect, useState } from 'react'
import TrustOrder from '../components/TrustOrder'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { del, get, post, put } from '../api'
import { timeAgo, useApp } from '../context'
import { Empty, ErrorNote, Modal } from '../components/ui'
import { RUN_STATUS, scheduleLabel, type Connection, type Manifest } from '../discoveryApi'
import { CollectorStatus } from './admin/Collectors'

function RunStatus({ s }: { s?: string }) {
  if (!s) return <span className="muted">never run</span>
  const [cls, label] = RUN_STATUS[s] ?? ['', s]
  return <span className={'status-pill ' + cls}>{label}</span>
}

function where(c: Connection) {
  if (c.managed === 'server') return <span>In Taisclann</span>
  if (c.managed === 'manual') return <span className="muted">Configuration file</span>
  return <span>{c.collectorName ?? 'collector'} {c.collectorStatus && <CollectorStatus c={{ status: c.collectorStatus as any }} />}</span>
}

/** The adapter gallery: what can be connected, and how many connections each has. */
export function Gallery({ adapters }: { adapters: Manifest[] }) {
  const cats = [...new Set(adapters.map((a) => a.category))]
  return (
    <>
      {cats.map((cat) => (
        <div key={cat} className="add-group">
          <h3>{cat}</h3>
          <div className="add-cards">
            {adapters.filter((a) => a.category === cat).map((a) => (
              <Link key={a.name} className="add-card accent" to={`/discovery/connect/${a.name}`}>
                <strong>{a.title}{a.status !== 'core' && <span className="pill">{a.status}</span>}</strong>
                <span>{a.description}</span>
                <span className="small">
                  {a.connections ? <>{a.connections} connection{a.connections === 1 ? '' : 's'} · add another</> : <em>Set up</em>}
                  {a.failing ? <strong className="missing"> · {a.failing} failing</strong> : null}
                </span>
              </Link>
            ))}
          </div>
        </div>
      ))}
    </>
  )
}

export function ConnectionTable({ items }: { items: Connection[] }) {
  if (items.length === 0) return <Empty title="No connections yet"><p>Choose a source above to set one up.</p></Empty>
  return (
    <div className="table-wrap">
      <table className="table">
        <thead><tr><th>Connection</th><th>Adapter</th><th>Runs</th><th>Schedule</th><th>Last run</th><th>Items</th></tr></thead>
        <tbody>
          {items.map((c) => (
            <tr key={c.name} className={c.enabled ? '' : 'faded'}>
              <td><Link to={`/discovery/connections/${c.name}`}><strong>{c.displayName || c.name}</strong></Link><div className="muted small">{c.name}{!c.enabled && ' · paused'}</div></td>
              <td>{c.adapterTitle ?? c.adapter ?? <span className="muted">—</span>}</td>
              <td className="small">{where(c)}</td>
              <td className="small">{c.managed === 'manual' ? '—' : c.managed === 'server' ? 'When a file is uploaded' : scheduleLabel(c.schedule)}</td>
              <td><RunStatus s={c.lastRunStatus ?? (c.lastRunAt ? 'ok' : undefined)} />{c.lastRunAt && <div className="muted small">{timeAgo(c.lastRunAt)}</div>}</td>
              <td className="small">
                {c.records?.approved ?? 0} approved
                {c.records?.pending ? <> · <Link className="in-text" to={`/discovery?view=pending&source=${encodeURIComponent(c.name)}`}>{c.records.pending} to review</Link></> : null}
                {c.records?.missing ? <> · {c.records.missing} no longer seen</> : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** /discovery/connections: the gallery and every connection. */
export default function Connections() {
  const [params] = useSearchParams()
  const adapterFilter = params.get('adapter') ?? ''
  const [adapters, setAdapters] = useState<Manifest[]>([])
  const [items, setItems] = useState<Connection[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    get<{ items: Manifest[] }>('/api/adapters').then((r) => setAdapters(r.items)).catch((e) => setError(e.message))
    get<{ items: Connection[] }>('/api/connections' + (adapterFilter ? `?adapter=${adapterFilter}` : '')).then((r) => setItems(r.items)).catch((e) => setError(e.message))
  }, [adapterFilter])
  const filtered = adapters.find((a) => a.name === adapterFilter)
  return (
    <div>
      <p className="small"><Link to="/discovery">← Discovery</Link></p>
      <div className="page-head">
        <div>
          <h1>{filtered ? `${filtered.title} connections` : 'Discovery connections'}</h1>
          <p className="muted">Each connection reads one source on a schedule. What it finds waits for review before it reaches the register.</p>
        </div>
        {filtered && <Link className="btn primary" to={`/discovery/connect/${filtered.name}`}>＋ Add connection</Link>}
      </div>
      <ErrorNote error={error} />
      {!filtered && <><h2>Connect a source</h2><Gallery adapters={adapters} /></>}
      <h2>{filtered ? 'Connections' : 'All connections'}</h2>
      {items ? <ConnectionTable items={items} /> : <p className="muted">Loading…</p>}
      {filtered && <p className="small"><Link to="/discovery/connections">All sources</Link></p>}
      {!filtered && <TrustOrder />}
    </div>
  )
}

/** /discovery/connections/:name */
export function ConnectionDetail() {
  const { name } = useParams()
  const nav = useNavigate()
  const { types } = useApp()
  const [c, setC] = useState<Connection | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [review, setReview] = useState<{ autoApprove: Record<string, string>; authoritativeFields: Record<string, string[]> } | null>(null)
  const load = useCallback(() => { get<Connection>(`/api/connections/${name}`).then(setC).catch((e) => setError(e.message)) }, [name])
  useEffect(load, [load])
  useEffect(() => {
    if (!c?.runRequestedAt && c?.runs?.[0]?.status !== 'running') return
    const t = setInterval(load, 3000)
    return () => clearInterval(t)
  }, [c, load])
  const act = async (fn: () => Promise<any>) => { setError(null); try { await fn(); load() } catch (e: any) { setError(e.message) } }
  if (!c) return <div>{error ? <ErrorNote error={error} /> : <p className="muted">Loading…</p>}</div>
  const m = c.manifest
  const readOnly = c.managed === 'manual'
  const typesShown = m?.types.includes('any') ? types.map((t) => t.key) : (m?.types ?? Object.keys(c.autoApprove ?? {}))

  return (
    <div>
      <p className="small"><Link to="/discovery/connections">← Connections</Link></p>
      <div className="page-head">
        <div>
          <h1>{c.displayName || c.name} {!c.enabled && <span className="pill">paused</span>}</h1>
          <p className="muted">
            {c.adapterTitle ?? c.adapter ?? 'Collector'} · {where(c)} · {c.managed === 'agent' ? scheduleLabel(c.schedule) : c.managed === 'server' ? 'runs when a file is uploaded' : 'schedule set in its configuration file'}
          </p>
        </div>
        <div className="row">
          {!readOnly && <button className="btn primary" disabled={!!c.runRequestedAt} onClick={() => act(() => post(`/api/connections/${c.name}/run`, {}))}>{c.runRequestedAt ? 'Run requested…' : 'Run now'}</button>}
          {!readOnly && c.adapter && <Link className="btn" to={`/discovery/connect/${c.adapter}?edit=${c.name}`}>Edit</Link>}
          {!readOnly && <button className="btn ghost" onClick={() => act(() => put(`/api/connections/${c.name}`, { enabled: !c.enabled }))}>{c.enabled ? 'Pause' : 'Resume'}</button>}
          {c.adapter && <Link className="btn ghost" to={`/discovery/connect/${c.adapter}?from=${c.name}`} title="The same source for another environment">Duplicate</Link>}
          <button className="btn ghost danger" onClick={() => confirm(`Delete ${c.displayName || c.name}? Items waiting for review are removed; approved fact sheets stay.`) && act(async () => { await del(`/api/connections/${c.name}`); nav('/discovery/connections') })}>Delete</button>
        </div>
      </div>
      <ErrorNote error={error} />
      {readOnly && <div className="note">This connection is managed in a collector's configuration file, so its settings are read-only here. Its runs and review settings still appear here.</div>}
      {c.lastRunStatus === 'failed' && c.lastError && <div className="note error"><strong>The last run failed.</strong> {c.lastError}</div>}

      <div className="grid2">
        <section className="card">
          <div className="card-head"><h2>Items</h2></div>
          <dl className="facts">
            <dt>Approved</dt><dd>{c.records?.approved ?? 0}</dd>
            <dt>Waiting for review</dt><dd>{c.records?.pending ? <Link to="/discovery?view=pending">{c.records.pending}</Link> : 0}</dd>
            <dt>No longer seen</dt><dd>{c.records?.missing ? <Link to="/discovery?view=missing">{c.records.missing}</Link> : 0}</dd>
            <dt>Rejected</dt><dd>{c.records?.rejected ?? 0}</dd>
          </dl>
        </section>
        <section className="card">
          <div className="card-head"><h2>Access checks</h2>{c.lastChecksAt && <span className="muted small">{timeAgo(c.lastChecksAt)}</span>}</div>
          {c.lastChecks?.length ? (
            <ul className="checks">{c.lastChecks.map((ch, i) => <li key={i} className={ch.ok ? 'ok' : 'fail'}><span aria-hidden>{ch.ok ? '✓' : '✗'}</span> <strong>{ch.name}</strong> {ch.detail && <span className="muted small">{ch.detail}</span>}</li>)}</ul>
          ) : <p className="muted small">Run a test from Edit to check access and permissions.</p>}
          {m?.permissions && m.permissions.length > 0 && <details className="small"><summary>What this connection can see</summary><ul>{m.permissions.map((p) => <li key={p.name}><strong>{p.name}</strong>: {p.detail}</li>)}</ul></details>}
        </section>
      </div>

      <section className="card">
        <div className="card-head"><h2>Runs</h2></div>
        {!c.runs?.length ? <p className="muted">No runs yet.</p> : (
          <table className="table compact">
            <thead><tr><th>Started</th><th>Result</th><th>Trigger</th><th className="right">Seen</th><th className="right">New</th><th className="right">Updated</th><th className="right">Changes</th><th className="right">No longer seen</th><th className="right">Duration</th></tr></thead>
            <tbody>
              {c.runs.map((r) => (
                <tr key={r.id}>
                  <td className="nowrap">{new Date(r.startedAt).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}</td>
                  <td><RunStatus s={r.status} />{r.error && <div className="small missing">{r.error}</div>}{r.warnings?.map((w, i) => <div key={i} className="small muted">{w}</div>)}</td>
                  <td className="small">{r.trigger ?? ''}</td>
                  <td className="right" title={Object.entries(r.itemsByType ?? {}).map(([t, n]) => `${n} ${t}`).join(', ')}>{r.counts?.received ?? 0}</td>
                  <td className="right">{r.counts?.new ?? 0}</td>
                  <td className="right">{r.counts?.updated ?? 0}</td>
                  <td className="right">{r.counts?.conflicts ?? 0}</td>
                  <td className="right">{r.counts?.missing ?? 0}</td>
                  <td className="right small">{r.durationMs !== undefined ? `${Math.max(1, Math.round(r.durationMs / 1000))} s` : ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <div className="grid2">
        {c.config && (
          <section className="card">
            <div className="card-head"><h2>Settings</h2></div>
            <dl className="facts">
              {(m?.fields ?? []).filter((f) => f.type !== 'secret' && c.config![f.key] !== undefined && c.config![f.key] !== null && f.type !== 'mapping').map((f) => (
                <span key={f.key} style={{ display: 'contents' }}><dt>{f.label}</dt><dd>{Array.isArray(c.config![f.key]) ? c.config![f.key].join(', ') : String(c.config![f.key])}</dd></span>
              ))}
              {c.config.contentBytes !== undefined && <><dt>Uploaded file</dt><dd>{c.config.fileName ?? 'file'} ({Math.ceil(c.config.contentBytes / 1024)} KB)</dd></>}
              {(m?.fields ?? []).filter((f) => f.type === 'mapping' && c.config![f.key]).map((f) => <span key={f.key} style={{ display: 'contents' }}><dt>{f.label}</dt><dd><details><summary>Show</summary><pre className="code">{c.config![f.key]}</pre></details></dd></span>)}
              {(c.secretsSet ?? []).map((k) => <span key={k} style={{ display: 'contents' }}><dt>{m?.fields.find((f) => f.key === k)?.label ?? k}</dt><dd>Set, sealed to the collector</dd></span>)}
            </dl>
          </section>
        )}
        <section className="card">
          <div className="card-head"><h2>Review</h2><button className="btn small ghost" onClick={() => setReview({ autoApprove: { ...(c.autoApprove ?? {}) }, authoritativeFields: { ...(c.authoritativeFields ?? {}) } })}>Change</button></div>
          <dl className="facts">
            <dt>Approved automatically</dt><dd>{Object.entries(c.autoApprove ?? {}).filter(([, v]) => v !== 'never').map(([t, v]) => `${t}: ${v === 'matched' ? 'matched items' : 'all items'}`).join(', ') || 'Nothing: every item is reviewed'}</dd>
            <dt>Trusted for</dt><dd>{Object.entries(c.authoritativeFields ?? {}).filter(([, f]) => f.length).map(([t, f]) => `${t}: ${f.join(', ')}`).join('; ') || 'No fields: values people set are never overwritten'}</dd>
            <dt>Environment</dt><dd>{!c.environmentRule || c.environmentRule.mode === 'none' ? 'Not set by this connection' : c.environmentRule.mode === 'fixed' ? 'One environment for everything' : [c.environmentRule.rules.length ? `${c.environmentRule.rules.length} rule${c.environmentRule.rules.length === 1 ? '' : 's'}` : '', c.environmentRule.useNaming ? 'codes in names' : ''].filter(Boolean).join(', then ') || 'Unknown: reviewers decide'}</dd>
          </dl>
        </section>
      </div>

      {review && (
        <Modal title="Review settings" onClose={() => setReview(null)} wide>
          <p className="muted"><strong>Approve automatically:</strong> “matched items” approves items that match exactly one existing fact sheet; “all items” also creates new ones. <strong>Trusted fields</strong> may overwrite values a person set: list field keys separated by commas.</p>
          <table className="table compact">
            <thead><tr><th>Type</th><th>Approve automatically</th><th>Trusted fields</th></tr></thead>
            <tbody>
              {typesShown.map((t) => (
                <tr key={t}>
                  <td>{types.find((x) => x.key === t)?.label ?? t}</td>
                  <td><select value={review.autoApprove[t] ?? 'never'} onChange={(e) => setReview({ ...review, autoApprove: { ...review.autoApprove, [t]: e.target.value } })}>
                    <option value="never">Never</option><option value="matched">Matched items</option><option value="all">All items</option></select></td>
                  <td><input value={(review.authoritativeFields[t] ?? []).join(', ')} placeholder="e.g. os, ipAddress"
                    onChange={(e) => setReview({ ...review, authoritativeFields: { ...review.authoritativeFields, [t]: e.target.value.split(',').map((x) => x.trim()).filter(Boolean) } })} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="modal-foot">
            <button className="btn" onClick={() => setReview(null)}>Cancel</button>
            <button className="btn primary" onClick={() => act(async () => { await put(`/api/connections/${c.name}`, review); setReview(null) })}>Save</button>
          </div>
        </Modal>
      )}
    </div>
  )
}
