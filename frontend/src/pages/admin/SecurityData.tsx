import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { get, post, put } from '../../api'
import { timeAgo, useApp } from '../../context'
import { ErrorNote, Modal } from '../../components/ui'

interface Settings {
  kev: boolean
  eol: boolean
  nvd: boolean
  offline: boolean
  kevUrl: string
  eolUrl: string
  nvdUrl: string
  hasNvdApiKey: boolean
}
interface FeedStatus { ok: boolean; at: string; detail: string }
interface Intel {
  settings: Settings
  running: boolean
  status?: Record<string, FeedStatus | string>
  cached?: { kev: number; kevUpdated: string; eolProducts: number; nvdChecked: number; nvdWithVulnerabilities: number }
  needs?: { products: string[]; cpes: number }
}
interface ProductRow {
  id: string; type: string; name: string; vendor: string; version: string; cpe: string
  match?: string; checked?: string; vulnerabilities?: number
}
interface CPEProduct { cpe: string; title: string }

const feeds: { key: 'kev' | 'eol' | 'nvd'; name: string; what: string; sends: string }[] = [
  { key: 'eol', name: 'End-of-life dates (endoflife.date)', what: 'When operating systems, databases and common products stop getting security updates, matched to servers, databases and clusters by name and version.',
    sends: 'The names of the products found, such as rhel or postgresql.' },
  { key: 'kev', name: "CISA's Known Exploited Vulnerabilities", what: 'Vulnerabilities being exploited in the wild, checked against the CVE IDs that Defender for Endpoint (or a person) records, and those the NVD finds.',
    sends: 'Nothing: the whole list is downloaded.' },
  { key: 'nvd', name: 'NIST National Vulnerability Database', what: 'Published vulnerabilities for products given a CPE name below, at the version recorded. Rate-limited: an API key from nvd.nist.gov makes it ten times faster.',
    sends: 'The CPE names you set: vendor, product and version.' },
]

export function SecurityData() {
  const { can } = useApp()
  const [intel, setIntel] = useState<Intel | null>(null)
  const [form, setForm] = useState<Settings | null>(null)
  const [apiKey, setApiKey] = useState('')
  const [showMirrors, setShowMirrors] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [note, setNote] = useState<string | null>(null)

  const load = useCallback(() => get<Intel>('/api/intel').then((i) => { setIntel(i); setForm((f) => f ?? i.settings) }).catch((e) => setError(e.message)), [])
  useEffect(() => { void load() }, [load])
  // While a refresh runs, check on it every few seconds.
  useEffect(() => {
    if (!intel?.running) return
    const t = setTimeout(() => void load(), 3000)
    return () => clearTimeout(t)
  }, [intel, load])

  if (!intel || !form) return <div><h1>Security data</h1><ErrorNote error={error} /></div>

  async function save(e: FormEvent) {
    e.preventDefault()
    setError(null); setNote(null)
    try {
      const i = await put<Intel>('/api/intel/settings', { ...form, nvdApiKey: apiKey })
      setIntel(i); setForm(i.settings); setApiKey('')
      setNote('Saved.' + (i.settings.offline || !(i.settings.kev || i.settings.eol || i.settings.nvd) ? '' : ' Refresh now to fetch the feeds; after that they refresh once a day.'))
    } catch (err: any) { setError(err.message) }
  }
  async function refresh() {
    setError(null); setNote(null)
    try { await post('/api/intel/refresh'); setNote('Refreshing. NVD lookups are rate-limited, so this can take some minutes.'); void load() } catch (err: any) { setError(err.message) }
  }
  const any = intel.settings.kev || intel.settings.eol || intel.settings.nvd
  const st = (k: string) => intel.status?.[k] as FeedStatus | undefined

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Security data</h1>
          <p className="muted">Outside data that <Link to="/findings">Findings</Link> checks the register against. Each feed is off until you turn it on, and is fetched by the Taisclann server (through its HTTPS proxy, if it has one) and kept in its encrypted database.</p>
        </div>
        {any && !intel.settings.offline && (
          <button className="btn primary" onClick={refresh} disabled={intel.running}>{intel.running ? 'Refreshing…' : 'Refresh now'}</button>
        )}
      </div>
      <ErrorNote error={error} />
      {note && <div className="note good">{note}</div>}

      <form className="card" onSubmit={save}>
        <h2>Feeds</h2>
        {feeds.map((f) => (
          <div key={f.key} className="feed">
            <label className="check"><input type="checkbox" checked={form[f.key]} onChange={(e) => setForm({ ...form, [f.key]: e.target.checked })} />
              <span><strong>{f.name}</strong></span></label>
            <p className="muted small">{f.what} <em>Sent out: {f.sends}</em></p>
            {intel.settings[f.key] && st(f.key) && (
              <p className={'small ' + (st(f.key)!.ok ? 'muted' : 'bad-text')}>{st(f.key)!.ok ? 'Last refreshed' : 'Last refresh failed'} {timeAgo(st(f.key)!.at)}: {st(f.key)!.detail}</p>
            )}
          </div>
        ))}
        {form.nvd && (
          <label>NVD API key
            <input type="password" autoComplete="off" value={apiKey} onChange={(e) => setApiKey(e.target.value)}
              placeholder={intel.settings.hasNvdApiKey ? 'Saved: leave empty to keep it' : 'Optional: request one free at nvd.nist.gov'} />
          </label>
        )}
        <label className="check"><input type="checkbox" checked={form.offline} onChange={(e) => setForm({ ...form, offline: e.target.checked })} />
          <span><strong>No internet access</strong>: never fetch; use only files imported below</span></label>
        <button type="button" className="link-btn" onClick={() => setShowMirrors((x) => !x)}>{showMirrors ? 'Hide' : 'Use'} internal mirrors</button>
        {showMirrors && (
          <div className="form-col">
            <label>KEV catalogue address<input value={form.kevUrl} onChange={(e) => setForm({ ...form, kevUrl: e.target.value })} /></label>
            <label>endoflife.date API address<input value={form.eolUrl} onChange={(e) => setForm({ ...form, eolUrl: e.target.value })} /></label>
            <label>NVD API address<input value={form.nvdUrl} onChange={(e) => setForm({ ...form, nvdUrl: e.target.value })} /></label>
          </div>
        )}
        <div className="row" style={{ marginTop: 12 }}><button className="btn primary">Save</button></div>
      </form>

      {intel.cached && (
        <section className="card">
          <h2>What is held</h2>
          <dl className="facts">
            <div><dt>Known exploited vulnerabilities</dt><dd>{intel.cached.kev}{intel.cached.kevUpdated && <span className="muted small"> (updated {timeAgo(intel.cached.kevUpdated)})</span>}</dd></div>
            <div><dt>End-of-life products</dt><dd>{intel.cached.eolProducts} of {intel.needs?.products.length ?? 0} found in the register</dd></div>
            <div><dt>NVD lookups</dt><dd>{intel.cached.nvdChecked} of {intel.needs?.cpes ?? 0} products, {intel.cached.nvdWithVulnerabilities} with vulnerabilities</dd></div>
          </dl>
          {(intel.needs?.products.length ?? 0) > 0 && <p className="muted small">Products found for end-of-life dates: {intel.needs!.products.join(', ')}</p>}
        </section>
      )}

      <ImportCard onDone={load} products={intel.needs?.products ?? []} />
      {can('inventory:write') && <CPECard nvdOn={intel.settings.nvd && !intel.settings.offline} />}
      <SecurityChecks />
    </div>
  )
}

interface CheckSettings { enabled: boolean; tls: boolean; dns: boolean; osv: boolean; everyHours: number; names: string; osvUrl?: string }

// SecurityChecks: the continuous checks (checks.go), off until turned on.
function SecurityChecks() {
  const [cs, setCs] = useState<CheckSettings | null>(null)
  const [state, setState] = useState<{ running: boolean; lastAt?: string; lastError?: string } | null>(null)
  const [counts, setCounts] = useState<Record<string, number>>({})
  const [error, setError] = useState<string | null>(null)
  const [note, setNote] = useState<string | null>(null)
  const load = useCallback(() => {
    get<{ settings: CheckSettings; state: any; findings: Record<string, number> }>('/api/checks').then((r) => { setCs(r.settings); setState(r.state); setCounts(r.findings ?? {}) }).catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])
  if (!cs) return error ? <ErrorNote error={error} /> : null
  const set = (k: keyof CheckSettings, v: any) => setCs({ ...cs, [k]: v })
  async function save(e: FormEvent) {
    e.preventDefault(); setError(null); setNote(null)
    try { await put('/api/checks', cs); setNote('Saved.'); load() } catch (err: any) { setError(err.message) }
  }
  async function runNow() {
    setError(null); setNote('Running…')
    try { const r = await post<Record<string, number>>('/api/checks/run'); setNote(`Done: ${Object.entries(r).map(([k, n]) => `${n} from ${k}`).join(', ') || 'nothing to check'}.`); load() } catch (err: any) { setError(err.message); setNote(null) }
  }
  const label: Record<string, string> = { tls: 'certificates and TLS', dns: 'DNS takeover', osv: 'OSV', trivy: 'Trivy', nuclei: 'Nuclei' }
  return (
    <form className="card form-col" onSubmit={save}>
      <h2>Security checks</h2>
      <p className="muted">Checks that run from Taisclann on a schedule, each result a finding on the record it is about. Off until you turn them on. Trivy and Nuclei run in the optional scanner container and send their results here (docs/SECURITY_CHECKS.md).</p>
      <ErrorNote error={error} />
      {note && <div className="note good">{note}</div>}
      <label className="check"><input type="checkbox" checked={cs.enabled} onChange={(e) => set('enabled', e.target.checked)} /> <span><strong>Run the security checks</strong></span></label>
      <label className="check"><input type="checkbox" checked={cs.tls} onChange={(e) => set('tls', e.target.checked)} /> <span>Certificates and TLS versions of DNS names (connects to port 443)</span></label>
      <label className="check"><input type="checkbox" checked={cs.dns} onChange={(e) => set('dns', e.target.checked)} /> <span>DNS names that could be taken over (CNAMEs to cloud names that no longer exist)</span></label>
      <label className="check"><input type="checkbox" checked={cs.osv} onChange={(e) => set('osv', e.target.checked)} /> <span>Packages on Debian, Ubuntu and Alpine servers against the OSV database (sends package names and versions to api.osv.dev)</span></label>
      <div className="row">
        <label>Names to check
          <select value={cs.names} onChange={(e) => set('names', e.target.value)}><option value="public">Public names only</option><option value="all">All names (Taisclann must reach them)</option></select>
        </label>
        <label>Run every (hours)<input type="number" min={1} max={720} value={cs.everyHours} onChange={(e) => set('everyHours', Number(e.target.value))} /></label>
      </div>
      {state && <p className="small muted">{state.running ? 'Running now.' : state.lastAt ? `Last run ${timeAgo(state.lastAt)}.` : 'Not run yet.'} {Object.entries(counts).map(([k, n]) => `${n} ${label[k] ?? k}`).join(', ')}{state.lastError && <span className="bad-text"> {state.lastError}</span>}</p>}
      <div className="row"><button className="btn primary">Save</button>{cs.enabled && <button type="button" className="btn" onClick={runNow}>Run now</button>}</div>
    </form>
  )
}

function ImportCard({ onDone, products }: { onDone: () => void; products: string[] }) {
  const [kind, setKind] = useState<'kev' | 'eol'>('kev')
  const [product, setProduct] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  async function upload(e: FormEvent) {
    e.preventDefault()
    if (!file) return
    setMsg(null)
    try {
      const q = kind === 'kev' ? 'kind=kev' : `kind=eol&product=${encodeURIComponent(product.trim().toLowerCase())}`
      const r = await post<{ imported: number }>(`/api/intel/import?${q}`, JSON.parse(await file.text()))
      setMsg({ ok: true, text: `Imported ${r.imported} ${kind === 'kev' ? 'vulnerabilities' : 'release cycles'}.` })
      onDone()
    } catch (err: any) { setMsg({ ok: false, text: err instanceof SyntaxError ? 'That file is not JSON.' : err.message }) }
  }
  return (
    <form className="card" onSubmit={upload}>
      <h2>Import files</h2>
      <p className="muted small">For networks with no internet access: download the files elsewhere and bring them in.
        CISA's catalogue is <code>known_exploited_vulnerabilities.json</code> on cisa.gov; each endoflife.date product is <code>https://endoflife.date/api/&lt;product&gt;.json</code>.</p>
      <div className="row">
        <label>File
          <select value={kind} onChange={(e) => setKind(e.target.value as 'kev' | 'eol')}>
            <option value="kev">CISA KEV catalogue</option>
            <option value="eol">endoflife.date product</option>
          </select>
        </label>
        {kind === 'eol' && (
          <label>Product
            <input list="eol-products" value={product} onChange={(e) => setProduct(e.target.value)} placeholder="rhel" required />
            <datalist id="eol-products">{products.map((p) => <option key={p} value={p} />)}</datalist>
          </label>
        )}
        <label>JSON file<input type="file" accept=".json,application/json" onChange={(e) => setFile(e.target.files?.[0] ?? null)} required /></label>
      </div>
      {msg && <div className={'note ' + (msg.ok ? 'good' : 'error')}>{msg.text}</div>}
      <div className="row" style={{ marginTop: 10 }}><button className="btn" disabled={!file}>Import</button></div>
    </form>
  )
}

function CPECard({ nvdOn }: { nvdOn: boolean }) {
  const [rows, setRows] = useState<ProductRow[]>([])
  const [choosing, setChoosing] = useState<ProductRow | null>(null)
  const [filter, setFilter] = useState<'all' | 'unset'>('unset')
  const [error, setError] = useState<string | null>(null)
  const load = useCallback(() => get<ProductRow[]>('/api/intel/products').then(setRows).catch((e) => setError(e.message)), [])
  useEffect(() => { void load() }, [load])
  const shown = rows.filter((r) => filter === 'all' || !r.cpe)

  return (
    <section className="card">
      <div className="card-head">
        <h2>Products for NVD lookups</h2>
        <select aria-label="Which products to show" value={filter} onChange={(e) => setFilter(e.target.value as 'all' | 'unset')} style={{ width: 'auto' }}>
          <option value="unset">Without a CPE name</option>
          <option value="all">All</option>
        </select>
      </div>
      <p className="muted small">The NVD knows products by CPE name, and names like "Electronic Patient Record Client" rarely match one by themselves, so a person chooses. Products need a version too.
        {!nvdOn && ' Turn the NVD feed on (with internet access) to search.'}</p>
      <ErrorNote error={error} />
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Product</th><th>Version</th><th>CPE name</th><th>Vulnerabilities</th><th></th></tr></thead>
          <tbody>
            {shown.length === 0 && <tr><td colSpan={5} className="muted">Nothing here.</td></tr>}
            {shown.map((r) => (
              <tr key={r.type + r.id}>
                <td><Link to={`/fs/${r.type}/${r.id}`}>{r.name}</Link>{r.vendor && <div className="muted small">{r.vendor}</div>}</td>
                <td>{r.version || <span className="muted">none</span>}</td>
                <td>{r.cpe ? <code>{r.cpe}</code> : <span className="muted">—</span>}</td>
                <td>{r.checked ? r.vulnerabilities : r.match ? <span className="muted">next refresh</span> : <span className="muted">—</span>}</td>
                <td className="nowrap right"><button className="btn small" disabled={!nvdOn} onClick={() => setChoosing(r)}>{r.cpe ? 'Change' : 'Find'}</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {choosing && <CPEPicker row={choosing} onClose={() => setChoosing(null)} onSaved={() => { setChoosing(null); void load() }} />}
    </section>
  )
}

function CPEPicker({ row, onClose, onSaved }: { row: ProductRow; onClose: () => void; onSaved: () => void }) {
  const [q, setQ] = useState(`${row.vendor} ${row.name.replace(/\s*\(.*\)$/, '')}`.trim())
  const [results, setResults] = useState<CPEProduct[] | null>(null)
  const [manual, setManual] = useState(row.cpe)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  async function search(e?: FormEvent) {
    e?.preventDefault()
    setBusy(true); setError(null)
    try { setResults(await get<CPEProduct[]>(`/api/intel/cpe?q=${encodeURIComponent(q)}`)) } catch (err: any) { setError(err.message) } finally { setBusy(false) }
  }
  useEffect(() => { if (q) void search() }, []) // eslint-disable-line react-hooks/exhaustive-deps
  async function choose(cpe: string) {
    setError(null)
    try {
      const { doc } = await get<{ doc: { data: Record<string, unknown>; version: number } }>(`/api/fs/${row.type}/${row.id}`)
      const data = { ...doc.data }
      if (cpe) data.cpe = cpe
      else delete data.cpe
      await put(`/api/fs/${row.type}/${row.id}`, { data, version: doc.version })
      onSaved()
    } catch (err: any) { setError(err.message) }
  }
  return (
    <Modal title={`CPE name for ${row.name}`} onClose={onClose} wide>
      <form onSubmit={search} className="row">
        <label style={{ flex: 1 }}>Search the NVD<input value={q} onChange={(e) => setQ(e.target.value)} /></label>
        <button className="btn" disabled={busy}>{busy ? 'Searching…' : 'Search'}</button>
      </form>
      <ErrorNote error={error} />
      {results && results.length === 0 && <p className="muted">No products found. Try fewer or other words, such as the supplier's name alone.</p>}
      {results && results.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Product</th><th>CPE name</th><th></th></tr></thead>
            <tbody>{results.map((p) => (
              <tr key={p.cpe}><td>{p.title || <span className="muted">no title</span>}</td><td><code>{p.cpe}</code></td>
                <td className="right"><button className="btn small primary" onClick={() => choose(p.cpe)}>Choose</button></td></tr>
            ))}</tbody>
          </table>
        </div>
      )}
      <form className="row" style={{ marginTop: 12 }} onSubmit={(e) => { e.preventDefault(); void choose(manual.trim()) }}>
        <label style={{ flex: 1 }}>Or type it<input value={manual} onChange={(e) => setManual(e.target.value)} placeholder="cpe:2.3:a:vendor:product" /></label>
        <button className="btn">{manual.trim() ? 'Save' : 'Clear'}</button>
      </form>
      <p className="muted small">Only the vendor and product are needed: the version comes from the fact sheet ({row.version || 'none recorded yet'}).</p>
    </Modal>
  )
}
