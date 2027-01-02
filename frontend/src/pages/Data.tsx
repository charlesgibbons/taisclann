import { useEffect, useState, type FormEvent } from 'react'
import { TwoStepCard } from '../components/TwoStep'
import { Link, useSearchParams } from 'react-router-dom'
import { download, get, post, type Finding } from '../api'
import { useApp } from '../context'
import { ErrorNote, Severity, TypeBadge } from '../components/ui'

export function Export() {
  const { types } = useApp()
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState('')
  const run = async (path: string) => {
    setBusy(path)
    setError(null)
    try {
      await download(path)
    } catch (e: any) {
      setError(e.message)
    } finally {
      setBusy('')
    }
  }
  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Export</h1>
          <p className="muted">Exports contain your organisation's private data. Each export is recorded in the audit log. Store downloaded files securely.</p>
        </div>
      </div>
      <ErrorNote error={error} />
      <div className="add-cards">
        <button className="add-card" onClick={() => run('/api/export/servicenow')} disabled={!!busy}>
          <strong>ServiceNow CMDB pack</strong>
          <span>ZIP of CSVs per CMDB class (cmdb_ci_business_app, cmdb_ci_server, cmdb_ci_db_instance, cmdb_ci_dns_name…) plus cmdb_rel_ci relationships, with import notes.</span>
        </button>
        <button className="add-card" onClick={() => run('/api/export/json')} disabled={!!busy}>
          <strong>Full JSON bundle</strong>
          <span>Everything, including the metamodel and relations. Use it for backups, migration and API integrations; Taisclann can import it again.</span>
        </button>
        <button className="add-card" onClick={() => run('/api/export/graphml')} disabled={!!busy}>
          <strong>GraphML</strong>
          <span>The dependency graph for yEd, Gephi, Neo4j (via APOC) and other graph tools.</span>
        </button>
      </div>
      <h2>CSV by fact sheet type</h2>
      <p className="muted">Works with Jira Service Management Assets, TOPdesk, iTop, Excel and most service management tools' import wizards.</p>
      <div className="chip-row">
        {types.map((t) => (
          <button key={t.key} className="chip" onClick={() => run(`/api/export/csv/${t.key}`)} disabled={!!busy}>
            <i className="dot" style={{ background: t.colour }} /> {t.plural}
          </button>
        ))}
      </div>
    </div>
  )
}

export function Import() {
  const { types, can } = useApp()
  const [format, setFormat] = useState<'csv' | 'json'>('csv')
  const [type, setType] = useState('application')
  const [mode, setMode] = useState('upsert')
  const [content, setContent] = useState('')
  const [fileName, setFileName] = useState('')
  const [result, setResult] = useState<any>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function onFile(f: File | undefined) {
    if (!f) return
    if (f.size > 25 * 1024 * 1024) return setError('Files over 25 MB are not supported in the browser import.')
    setFileName(f.name)
    setFormat(f.name.toLowerCase().endsWith('.json') ? 'json' : 'csv')
    setContent(await f.text())
  }

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    setResult(null)
    try {
      setResult(await post('/api/import', { format, type, mode, content }))
    } catch (err: any) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const sel = types.find((t) => t.key === type)
  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Import</h1>
          <p className="muted">Bring in data from your own spreadsheets, or restore a Taisclann export.</p>
        </div>
      </div>
      {can('ingest:review') && (
        <section className="card import-hero">
          <div>
            <h2>Import a spreadsheet</h2>
            <p>An Excel workbook or CSV in your own layout: map each column onto Taisclann's fields, add new fields, link rows to servers or departments, and check a preview. The rows go to the review queue, and next month's file reuses the mapping.</p>
          </div>
          <Link className="btn primary" to="/import/spreadsheet">Import a spreadsheet</Link>
        </section>
      )}
      {can('import:run') && <h2 className="section-title">Quick import, straight into the register</h2>}
      {can('import:run') && <form className="card form-col" onSubmit={submit}>
        <ErrorNote error={error} />
        <label>File
          <input type="file" accept=".csv,.json,text/csv,application/json" onChange={(e) => onFile(e.target.files?.[0])} />
        </label>
        <div className="row">
          <label>Format
            <select value={format} onChange={(e) => setFormat(e.target.value as 'csv' | 'json')}>
              <option value="csv">CSV (header row)</option>
              <option value="json">JSON (Taisclann bundle or array)</option>
            </select>
          </label>
          <label>Fact sheet type
            <select value={type} onChange={(e) => setType(e.target.value)}>
              {types.map((t) => <option key={t.key} value={t.key}>{t.label}</option>)}
            </select>
          </label>
          <label>When a name already exists
            <select value={mode} onChange={(e) => setMode(e.target.value)}>
              <option value="upsert">Update the existing fact sheet</option>
              <option value="create">Create a new one anyway</option>
            </select>
          </label>
        </div>
        {format === 'csv' && sel && (
          <p className="muted small">
            The CSV needs a <code>name</code> column. Columns matching {sel.label.toLowerCase()} fields ({sel.fields.slice(0, 6).map((f) => f.key).join(', ')}…) fill those fields;
            any other column is kept as a custom attribute. Separate multiple values with semicolons.
          </p>
        )}
        <label>Content {fileName && <span className="muted">from {fileName}</span>}
          <textarea className="code" rows={10} value={content} onChange={(e) => setContent(e.target.value)} spellCheck={false}
            placeholder={format === 'csv' ? 'name,criticality,businessOwner\nPayroll,C1 Business critical,HR Director' : '{ "format": "taisclann.bundle.v1", … }'} />
        </label>
        <div className="row end">
          <button className="btn primary" disabled={!content.trim() || busy}>{busy ? 'Importing…' : 'Import'}</button>
        </div>
        {result && (
          <div className="note good">
            Created {result.created}, updated {result.updated}, relations {result.relations}, skipped {result.skipped}.
            {result.errors?.length > 0 && <ul>{result.errors.map((e: string, i: number) => <li key={i}>{e}</li>)}</ul>}
          </div>
        )}
      </form>}
    </div>
  )
}

interface FindingImpact {
  applications: string[]
  applicationCount: number
  capabilities: string[]
  organisations: string[]
  organisationCount: number
  highestCriticality?: string
  specialCategoryData: boolean
}
interface TicketRef { system: string; number?: string; url?: string; state: 'open' | 'resolved' | 'closed_unresolved'; status?: string }
type RankedFinding = Finding & { impact?: FindingImpact; stake: number; tickets?: TicketRef[]; timesOpened?: number }

function Tickets({ list }: { list?: TicketRef[] }) {
  if (!list?.length) return null
  return (
    <div>
      {list.map((t, i) => {
        const label = `${t.number || t.system}${t.state === 'closed_unresolved' ? ': closed, not fixed' : t.state === 'resolved' ? ': resolved' : ''}`
        return t.url
          ? <a key={i} className={`ticket-badge ${t.state}`} href={t.url} target="_blank" rel="noreferrer" title={t.status}>{label}</a>
          : <span key={i} className={`ticket-badge ${t.state}`} title={t.status}>{label}</span>
      })}
    </div>
  )
}

function ImpactCell({ im }: { im?: FindingImpact }) {
  if (!im || (im.applicationCount === 0 && im.organisationCount === 0 && im.capabilities.length === 0)) return <span className="muted">Nothing recorded depends on it</span>
  const more = (shown: string[], total: number) => (total > shown.length ? ` and ${total - shown.length} more` : '')
  return (
    <div className="impact-cell">
      {(im.highestCriticality || im.specialCategoryData) && (
        <div className="chip-row tight">
          {im.highestCriticality && <span className="pill pill-crit">{im.highestCriticality}</span>}
          {im.specialCategoryData && <span className="pill pill-special">Special category data</span>}
        </div>
      )}
      {im.applications.length > 0 && <div><span className="muted">Applications:</span> {im.applications.join(', ')}{more(im.applications, im.applicationCount)}</div>}
      {im.capabilities.length > 0 && <div><span className="muted">Capabilities:</span> {im.capabilities.join(', ')}</div>}
      {im.organisations.length > 0 && <div><span className="muted">Organisations:</span> {im.organisations.join(', ')}{more(im.organisations, im.organisationCount)}</div>}
    </div>
  )
}

export function Findings() {
  const [params, setParams] = useSearchParams()
  const [items, setItems] = useState<RankedFinding[]>([])
  const [error, setError] = useState<string | null>(null)
  const sev = params.get('severity') ?? ''
  useEffect(() => {
    get<RankedFinding[]>('/api/findings?impact=true').then(setItems).catch((e) => setError(e.message))
  }, [])
  const shown = sev ? items.filter((f) => f.severity === sev) : items
  const count = (s: string) => items.filter((f) => f.severity === s).length
  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Findings</h1>
          <p className="muted">Risks in the register, ranked by what is at stake: the criticality of what depends on each record, whether special category data is involved, and how much relies on it.</p>
        </div>
      </div>
      <ErrorNote error={error} />
      <div className="chip-row">
        <button className={'chip' + (sev === '' ? ' on' : '')} onClick={() => setParams({})}>All ({items.length})</button>
        {['high', 'medium', 'low', 'info'].map((s) => (
          <button key={s} className={'chip' + (sev === s ? ' on' : '')} onClick={() => setParams({ severity: s })}>{s} ({count(s)})</button>
        ))}
      </div>
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Severity</th><th>Finding</th><th>Fact sheet</th><th>What depends on it</th><th>Detail</th></tr></thead>
          <tbody>
            {shown.map((f) => (
              <tr key={f.id}>
                <td><Severity s={f.severity} /></td>
                <td>{f.title}{(f.timesOpened ?? 0) > 1 && <span className="reopened" title="Opened more than once in the last 30 days">opened {f.timesOpened} times</span>}<Tickets list={f.tickets} /></td>
                <td><Link to={`/fs/${f.type}/${f.docId}`} className="fs-link"><TypeBadge type={f.type} small /> {f.docName}</Link></td>
                <td className="small"><ImpactCell im={f.impact} /></td>
                <td className="muted">{f.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {shown.length === 0 && <p className="muted pad">No findings{sev ? ` at ${sev} severity` : ''}.</p>}
      </div>
    </div>
  )
}

export function Account() {
  const { me } = useApp()
  const [cur, setCur] = useState('')
  const [pw, setPw] = useState('')
  const [pw2, setPw2] = useState('')
  const [msg, setMsg] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  async function submit(e: FormEvent) {
    e.preventDefault()
    setMsg(null)
    setError(null)
    if (pw !== pw2) return setError('The new passwords do not match.')
    try {
      await post('/api/auth/password', { currentPassword: cur, newPassword: pw })
      setMsg('Password changed. Your other sessions have been signed out.')
      setCur('')
      setPw('')
      setPw2('')
    } catch (err: any) {
      setError(err.message)
    }
  }
  return (
    <div>
      <div className="page-head"><div><h1>Your account</h1></div></div>
      <section className="card">
        <dl className="facts">
          <div><dt>Name</dt><dd>{me?.displayName}</dd></div>
          <div><dt>Email</dt><dd>{me?.email}</dd></div>
          <div><dt>Roles</dt><dd>{me?.roles.join(', ')}</dd></div>
          <div><dt>Signed in with</dt><dd>{me?.authVia === 'oidc' ? 'Single sign-on' : 'Password' + ({ totp: ' and authenticator app', passkey: ' and passkey', recovery: ' and a recovery code' }[me?.mfa ?? ''] ?? '')}</dd></div>
        </dl>
      </section>
      {me?.authVia !== 'oidc' && (
        <form className="card form-col narrow" onSubmit={submit}>
          <h2>Change password</h2>
          <ErrorNote error={error} />
          {msg && <div className="note good">{msg}</div>}
          <label>Current password<input type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} required /></label>
          <label>New password (at least 12 characters)<input type="password" autoComplete="new-password" minLength={12} value={pw} onChange={(e) => setPw(e.target.value)} required /></label>
          <label>Confirm new password<input type="password" autoComplete="new-password" value={pw2} onChange={(e) => setPw2(e.target.value)} required /></label>
          <div className="row end"><button className="btn primary">Change password</button></div>
        </form>
      )}
      {me?.authVia !== 'oidc' && <TwoStepCard />}
    </div>
  )
}
