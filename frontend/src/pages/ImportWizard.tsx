import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { post, put, type FactSheetType, type Field } from '../api'
import { useApp } from '../context'
import { ErrorNote } from '../components/ui'

// Data → Import → Spreadsheet: upload a workbook or CSV, map each column onto
// a fact sheet type (existing fields, new fields, relationships), translate
// values, preview, then send it to the review queue. The mapping is saved as
// a file connection, so next month's file is recognised and reuses it.

type PlanColumn = {
  column: string
  target: 'field' | 'new' | 'relation' | 'ignore'
  field?: string
  kind?: string
  split?: string
  values?: Record<string, string>
  relation?: string
  toType?: string
  label?: string
  fieldType?: string
  options?: string[]
}
type Plan = { type: string; sheet?: string; headerRow?: number; key?: string; match?: string[]; columns: PlanColumn[]; complete?: boolean }
type Profile = { column: string; filled: number; samples: string[]; distinct: { value: string; count: number }[]; unique: boolean; kind: string; suggestion: PlanColumn; why: string }
type SheetView = { name: string; rowCount: number; headerRow: number; rows: string[][] }
type Template = { name: string; displayName: string; type: string; plan: Plan; score: number; missing: string[] | null; lastRunAt?: string }
type Inspect = { format: string; sheets: SheetView[]; templates: Template[] | null }
type Columns = { sheet: string; headerRow: number; rowCount: number; headers: string[]; columns: Profile[]; key: string; match: string[] | null }
type Preview = {
  rows: number
  counts: Record<'create' | 'update' | 'unchanged' | 'skipped', number>
  related: { type: string; total: number; existing: number; new: number }[]
  sample: { line: number; key: string; name: string; status: string; changes?: string[]; existing?: string }[]
  problems: { line: number; column: string; value: string; message: string }[] | null
  problemCount: number
}

const STEPS = ['File', 'Sheet and type', 'Columns', 'Values', 'Matching', 'Preview']
const MAX_BYTES = 15 * 1024 * 1024
const NEW_TYPES: [string, string][] = [['text', 'Text'], ['textarea', 'Long text'], ['number', 'Number'], ['date', 'Date'], ['select', 'Choice list'], ['tags', 'Tags (a list)']]

function toBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf)
  let s = ''
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(s)
}

function kindForField(f: Field | undefined): string {
  switch (f?.type) {
    case 'date': return 'date'
    case 'number': return 'number'
    case 'tags': return 'list'
  }
  return 'text'
}

function kindForNew(fieldType: string): string {
  return ({ date: 'date', number: 'number', tags: 'list' } as Record<string, string>)[fieldType] ?? 'text'
}

function slug(s: string): string {
  const base = s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 33)
  return 'import-' + (/^[a-z]/.test(base) ? base : 'file' + (base ? '-' + base : ''))
}

export default function ImportWizard() {
  const { types, relationTypes, can, reloadMetamodel, typeOf } = useApp()
  const [step, setStep] = useState(0)
  const [file, setFile] = useState<{ fileName: string; content: string; size: number } | null>(null)
  const [paste, setPaste] = useState('')
  const [inspect, setInspect] = useState<Inspect | null>(null)
  const [sheet, setSheet] = useState('')
  const [headerRow, setHeaderRow] = useState(1)
  const [type, setType] = useState('application')
  const [template, setTemplate] = useState<Template | null>(null)
  const [cols, setCols] = useState<Columns | null>(null)
  const [plan, setPlan] = useState<PlanColumn[]>([])
  const [key, setKey] = useState('')
  const [match, setMatch] = useState<string[]>([])
  const [complete, setComplete] = useState(false)
  const [preview, setPreview] = useState<Preview | null>(null)
  const [displayName, setDisplayName] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState<{ name: string; created: string[] } | null>(null)

  const fileBody = () => ({ fileName: file!.fileName, content: file!.content })
  const typeDef = typeOf(type)
  const fieldsByKey = useMemo(() => Object.fromEntries((typeDef?.fields ?? []).map((f) => [f.key, f])), [typeDef])
  const profiles = useMemo(() => Object.fromEntries((cols?.columns ?? []).map((p) => [p.column, p])), [cols])
  const fullPlan = (): Plan => ({ type, sheet: cols?.sheet ?? sheet, headerRow: cols?.headerRow ?? headerRow, key, match, columns: plan, complete })

  async function run<T>(fn: () => Promise<T>): Promise<T | undefined> {
    setBusy(true)
    setError(null)
    try {
      return await fn()
    } catch (e: any) {
      setError(e.message)
      return undefined
    } finally {
      setBusy(false)
    }
  }

  async function chooseFile(f: File | undefined) {
    if (!f) return
    if (f.size > MAX_BYTES) return setError('The file is larger than 15 MB. Save the sheet you need on its own, or as CSV.')
    const lower = f.name.toLowerCase()
    const content = lower.endsWith('.xlsx') || lower.endsWith('.xlsm') ? 'base64:' + toBase64(await f.arrayBuffer()) : await f.text()
    await load({ fileName: f.name, content, size: f.size })
  }

  async function load(next: { fileName: string; content: string; size: number }) {
    const res = await run(() => post<Inspect>('/api/imports/inspect', { fileName: next.fileName, content: next.content }))
    if (!res) return
    setFile(next)
    setInspect(res)
    setSheet(res.sheets[0].name)
    setHeaderRow(res.sheets[0].headerRow)
    setDisplayName(next.fileName.replace(/\.[^.]+$/, ''))
    setTemplate(null)
    setDone(null)
    setPreview(null)
    setStep(1)
  }

  function useTemplate(t: Template) {
    setTemplate(t)
    setType(t.type)
    setDisplayName(t.displayName || t.name)
    if (t.plan.sheet && inspect?.sheets.some((s) => s.name.toLowerCase() === t.plan.sheet!.toLowerCase())) setSheet(t.plan.sheet)
    if (t.plan.headerRow) setHeaderRow(t.plan.headerRow)
    setComplete(!!t.plan.complete)
  }

  async function loadColumns() {
    const res = await run(() => post<Columns>('/api/imports/columns', { ...fileBody(), sheet, headerRow, type, plan: template?.plan.type === type ? template.plan : undefined }))
    if (!res) return
    setCols(res)
    setPlan(res.columns.map((p) => ({ ...p.suggestion, column: p.column })))
    setKey(res.key ?? '')
    setMatch(res.match ?? [])
    setStep(2)
  }

  async function loadPreview() {
    const res = await run(() => post<Preview>('/api/imports/preview', { ...fileBody(), plan: fullPlan() }))
    if (res) {
      setPreview(res)
      setStep(5)
    }
  }

  const setCol = (i: number, patch: Partial<PlanColumn>) => setPlan((cur) => cur.map((c, j) => (j === i ? { ...c, ...patch } : c)))

  function chooseTarget(i: number, v: string) {
    const c = plan[i]
    const p = profiles[c.column]
    if (v === 'ignore') return setCol(i, { target: 'ignore' })
    if (v === 'relation') {
      const toType = c.toType ?? types.find((t) => t.key !== type)?.key ?? type
      return setCol(i, { target: 'relation', toType, relation: c.relation ?? relationTypes[0]?.key, split: c.split ?? ';' })
    }
    if (v === 'new') {
      const s = p?.suggestion.target === 'new' ? p.suggestion : null
      return setCol(i, { target: 'new', field: s?.field ?? (c.column.replace(/[^A-Za-z0-9]+(.)?/g, (_, ch) => (ch ? ch.toUpperCase() : '')).replace(/^./, (x) => x.toLowerCase()) || 'field'),
        label: s?.label ?? c.column, fieldType: s?.fieldType ?? 'text', kind: s?.kind ?? kindForNew(s?.fieldType ?? 'text'), options: s?.options, split: s?.split, values: undefined })
    }
    const fieldKey = v.slice('field:'.length)
    const f = fieldsByKey[fieldKey]
    const kind = p?.kind === 'bool' && f?.type === 'select' ? 'bool' : kindForField(f)
    const values = p?.suggestion.field === fieldKey ? p.suggestion.values : undefined
    setCol(i, { target: 'field', field: fieldKey, kind, split: kind === 'list' ? c.split ?? ';' : undefined, values })
  }

  const nameMapped = plan.some((c) => (c.target === 'field' || c.target === 'new') && c.field === 'name')
  const dupFields = useMemo(() => {
    const seen: Record<string, number> = {}
    for (const c of plan) if ((c.target === 'field' || c.target === 'new') && c.field) seen[c.field] = (seen[c.field] ?? 0) + 1
    return Object.keys(seen).filter((k) => seen[k] > 1)
  }, [plan])
  const newFields = plan.filter((c) => c.target === 'new' && c.field && !fieldsByKey[c.field])
  const valueCols = plan.map((c, i) => ({ c, i })).filter(({ c }) => c.target === 'field' && fieldsByKey[c.field ?? '']?.type === 'select' && c.kind !== 'bool')
  const mappedCols = plan.filter((c) => c.target === 'field' || c.target === 'new')
  const stepOK = [!!file, !!type, nameMapped && dupFields.length === 0, true, true, !!preview]

  async function send() {
    if (newFields.length && !can('metamodel:manage')) {
      return setError(`New fields need permission to change the metamodel. Ask an administrator to add ${newFields.map((c) => c.label || c.field).join(', ')}, or map those columns to existing fields or ignore them.`)
    }
    await run(async () => {
      // 1. New fields join the type first, so the review queue can show them.
      if (newFields.length && typeDef) {
        const t: FactSheetType = JSON.parse(JSON.stringify(typeDef))
        for (const c of newFields) {
          t.fields.push({ key: c.field!, label: c.label || c.column, type: (c.fieldType || 'text') as Field['type'],
            ...(c.fieldType === 'select' ? { options: c.kind === 'bool' ? ['Yes', 'No'] : c.options ?? [] } : {}), group: 'Imported' })
        }
        await put(`/api/metamodel/types/${type}`, t)
        await reloadMetamodel?.()
      }
      // 2. The connection: the file, its mapping, and a run into the queue.
      const config = { source: 'upload', fileName: file!.fileName, content: file!.content, format: 'auto', importPlan: fullPlan() }
      let name = template?.name ?? ''
      if (name) {
        await put(`/api/connections/${name}`, { displayName, config, run: true })
      } else {
        const base = slug(displayName || file!.fileName)
        for (let n = 1; ; n++) {
          name = n === 1 ? base : `${base.slice(0, 38)}-${n}`
          try {
            await post('/api/connections', { name, displayName: displayName || file!.fileName, adapter: 'file', managed: 'server', config, run: true })
            break
          } catch (e: any) {
            if (!/already exists/.test(e.message) || n > 20) throw e
          }
        }
      }
      setDone({ name, created: newFields.map((c) => c.label || c.field!) })
    })
  }

  if (done) {
    return (
      <div>
        <div className="page-head"><div><h1>Import a spreadsheet</h1></div></div>
        <section className="card form-col narrow">
          <h2>Sent to the review queue</h2>
          <p>{displayName} is being read now. Its rows wait in the review queue: approve them to add or update fact sheets.</p>
          {done.created.length > 0 && <p className="muted">New fields on {typeDef?.label ?? type}: {done.created.join(', ')}.</p>}
          <p className="muted">Next time, import the new file here: Taisclann recognises its columns and reuses this mapping.</p>
          <div className="row">
            <Link className="btn primary" to={`/discovery?source=${encodeURIComponent(done.name)}`}>Review the rows</Link>
            <Link className="btn" to={`/discovery/connections/${done.name}`}>The import's runs</Link>
            <button className="btn" onClick={() => { setDone(null); setFile(null); setInspect(null); setStep(0) }}>Import another file</button>
          </div>
        </section>
      </div>
    )
  }

  const currentSheet = inspect?.sheets.find((s) => s.name === sheet)
  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Import a spreadsheet</h1>
          <p className="muted">Map your own columns onto Taisclann's fields. Nothing changes until the rows are approved in the review queue.</p>
        </div>
      </div>
      <ol className="wizard-steps">
        {STEPS.map((s, i) => (
          <li key={s} className={(i === step ? 'on ' : '') + (i < step ? 'done' : '')}>
            <button disabled={i > step && !stepOK.slice(0, i).every(Boolean)} onClick={() => (i === 5 ? loadPreview() : setStep(i))}>{i + 1}. {s}</button>
          </li>
        ))}
      </ol>
      <ErrorNote error={error} />

      {step === 0 && (
        <section className="card form-col">
          <label>Excel workbook or CSV file
            <input type="file" accept=".xlsx,.xlsm,.csv,.tsv,.txt" disabled={busy} onChange={(e) => chooseFile(e.target.files?.[0])} />
          </label>
          <p className="muted small">Up to 15 MB. Excel files keep their dates and numbers; older .xls files need saving as .xlsx first.</p>
          <label>Or paste rows copied from a spreadsheet, with the headings
            <textarea className="code" rows={6} value={paste} onChange={(e) => setPaste(e.target.value)} spellCheck={false} />
          </label>
          <div className="row end">
            <button className="btn primary" disabled={!paste.trim() || busy} onClick={() => load({ fileName: 'pasted.tsv', content: paste, size: paste.length })}>Use the pasted rows</button>
          </div>
        </section>
      )}

      {step === 1 && inspect && (
        <section className="card form-col">
          {(inspect.templates ?? []).length > 0 && (
            <div className="note">
              {(inspect.templates ?? []).slice(0, 3).map((t) => (
                <div key={t.name} className="row" style={{ alignItems: 'center' }}>
                  <span style={{ flex: 1 }}>
                    This looks like <strong>{t.displayName || t.name}</strong>, imported before{t.lastRunAt ? ` (last on ${new Date(t.lastRunAt).toLocaleDateString('en-GB')})` : ''}.
                    {t.missing?.length ? <span className="muted"> Columns it no longer has: {t.missing.join(', ')}.</span> : null}
                  </span>
                  {template?.name === t.name
                    ? <button className="btn" onClick={() => setTemplate(null)}>Start afresh instead</button>
                    : <button className="btn primary" onClick={() => useTemplate(t)}>Use its mapping</button>}
                </div>
              ))}
            </div>
          )}
          <div className="row">
            {inspect.sheets.length > 1 && (
              <label>Sheet
                <select value={sheet} onChange={(e) => { setSheet(e.target.value); setHeaderRow(inspect.sheets.find((s) => s.name === e.target.value)?.headerRow ?? 1) }}>
                  {inspect.sheets.map((s) => <option key={s.name} value={s.name}>{s.name} ({s.rowCount} rows)</option>)}
                </select>
              </label>
            )}
            <label>Headings are on row
              <input type="number" min={1} max={currentSheet?.rowCount ?? 1} value={headerRow} onChange={(e) => setHeaderRow(Math.max(1, Number(e.target.value) || 1))} />
            </label>
            <label>Each row is
              <select value={type} onChange={(e) => setType(e.target.value)} disabled={!!template}>
                {types.map((t) => <option key={t.key} value={t.key}>{t.label}</option>)}
              </select>
            </label>
          </div>
          <p className="muted small">Click the row that holds the headings if it isn't the one marked.</p>
          {currentSheet && (
            <div className="table-wrap import-grid">
              <table className="table">
                <tbody>
                  {currentSheet.rows.map((r, i) => (
                    <tr key={i} className={i + 1 === headerRow ? 'header-row' : i + 1 < headerRow ? 'above' : ''} onClick={() => setHeaderRow(i + 1)}>
                      <th scope="row" className="muted">{i + 1}</th>
                      {(r ?? []).slice(0, 14).map((c, j) => <td key={j}>{c}</td>)}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="row end">
            <button className="btn primary" disabled={busy || !type} onClick={loadColumns}>{busy ? 'Reading…' : 'Next: columns'}</button>
          </div>
        </section>
      )}

      {step === 2 && cols && (
        <section className="card form-col">
          <p className="muted">{cols.rowCount} rows. Each column gets a suggestion; change any of them. New fields are added to {typeDef?.label ?? type} when you send the import.</p>
          {!nameMapped && <div className="note error">Map one column to {fieldsByKey.name?.label ?? 'Name'}: every fact sheet needs a name.</div>}
          {dupFields.length > 0 && <div className="note error">Two columns fill {dupFields.map((k) => fieldsByKey[k]?.label ?? k).join(', ')}: map one of them elsewhere.</div>}
          <div className="table-wrap">
            <table className="table import-map">
              <thead><tr><th>Your column</th><th>Values</th><th>Maps to</th><th>Details</th></tr></thead>
              <tbody>
                {plan.map((c, i) => {
                  const p = profiles[c.column]
                  const sel = c.target === 'field' ? `field:${c.field}` : c.target
                  return (
                    <tr key={c.column}>
                      <td><strong>{c.column}</strong><div className="muted small">{p?.filled ?? 0} filled</div></td>
                      <td className="small">{(p?.samples ?? []).slice(0, 3).map((s, j) => <div key={j} className="sample">{s}</div>)}</td>
                      <td>
                        <select aria-label={`Map ${c.column} to`} value={sel} onChange={(e) => chooseTarget(i, e.target.value)}>
                          <option value="ignore">Leave out</option>
                          <optgroup label={`${typeDef?.label ?? type} fields`}>
                            {(typeDef?.fields ?? []).filter((f) => f.type !== 'reference').map((f) => <option key={f.key} value={`field:${f.key}`}>{f.label}</option>)}
                          </optgroup>
                          <option value="new">New field…</option>
                          <option value="relation">Relationship to other fact sheets…</option>
                        </select>
                        {p?.why && <div className="muted small">Suggested: {p.why}</div>}
                      </td>
                      <td className="small">
                        {c.target === 'new' && (
                          <div className="form-col tight">
                            <label>Label <input value={c.label ?? ''} onChange={(e) => setCol(i, { label: e.target.value })} /></label>
                            <label>Kind
                              <select value={c.kind === 'bool' ? 'bool' : c.fieldType ?? 'text'} onChange={(e) => {
                                const v = e.target.value
                                if (v === 'bool') setCol(i, { fieldType: 'select', kind: 'bool', options: ['Yes', 'No'] })
                                else setCol(i, { fieldType: v, kind: kindForNew(v), options: v === 'select' ? (c.options?.length ? c.options : (p?.distinct ?? []).map((d) => d.value).sort()) : undefined, split: v === 'tags' ? c.split ?? ';' : undefined })
                              }}>
                                {NEW_TYPES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
                                <option value="bool">Yes or no</option>
                              </select>
                            </label>
                            {c.fieldType === 'select' && c.kind !== 'bool' && (
                              <label>Choices <input value={(c.options ?? []).join(', ')} onChange={(e) => setCol(i, { options: e.target.value.split(',').map((x) => x.trim()).filter(Boolean) })} /></label>
                            )}
                          </div>
                        )}
                        {c.target === 'relation' && (
                          <div className="form-col tight">
                            <label>Each row
                              <select value={c.relation} onChange={(e) => setCol(i, { relation: e.target.value })}>
                                {relationTypes.map((r) => <option key={r.key} value={r.key}>{r.label}</option>)}
                              </select>
                            </label>
                            <label>these
                              <select value={c.toType} onChange={(e) => setCol(i, { toType: e.target.value })}>
                                {types.map((t) => <option key={t.key} value={t.key}>{t.plural || t.label}</option>)}
                              </select>
                            </label>
                            <span className="muted">Matched by name; ones not in the register are proposed as new.</span>
                          </div>
                        )}
                        {(c.kind === 'list' || c.target === 'relation') && (
                          <label>Values separated by
                            <select value={c.split ?? ';'} onChange={(e) => setCol(i, { split: e.target.value })}>
                              <option value=";">semicolons</option>
                              <option value=",">commas</option>
                              <option value="|">bars ( | )</option>
                              <option value={'\n'}>new lines</option>
                            </select>
                          </label>
                        )}
                        {(c.kind === 'date' || c.kind === 'datetime') && <span className="muted">Read as dates; UK order (day first) when unclear.</span>}
                        {c.kind === 'number' && <span className="muted">Read as numbers; commas and £ are ignored.</span>}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
          <div className="row end">
            <button className="btn primary" disabled={!stepOK[2]} onClick={() => setStep(3)}>Next: values</button>
          </div>
        </section>
      )}

      {step === 3 && (
        <section className="card form-col">
          {valueCols.length === 0 && <p className="muted">No column needs its values translated: none of them fill a choice list.</p>}
          {valueCols.map(({ c, i }) => {
            const f = fieldsByKey[c.field!]
            const p = profiles[c.column]
            return (
              <fieldset key={c.column} className="plain">
                <legend>{c.column} → {f.label}</legend>
                <div className="table-wrap">
                  <table className="table">
                    <thead><tr><th>In your sheet</th><th>Rows</th><th>Becomes</th></tr></thead>
                    <tbody>
                      {(p?.distinct ?? []).map((d) => {
                        const exact = (f.options ?? []).find((o) => o.toLowerCase() === d.value.toLowerCase())
                        return (
                          <tr key={d.value}>
                            <td>{d.value}</td>
                            <td>{d.count}</td>
                            <td>
                              {exact ? <span className="muted">{exact} (already a choice)</span> : (
                                <select aria-label={`${d.value} becomes`} value={c.values?.[d.value] ?? ''} onChange={(e) => {
                                  const values = { ...(c.values ?? {}) }
                                  if (e.target.value) values[d.value] = e.target.value
                                  else delete values[d.value]
                                  setCol(i, { values })
                                }}>
                                  <option value="">Keep as written</option>
                                  {(f.options ?? []).map((o) => <option key={o} value={o}>{o}</option>)}
                                </select>
                              )}
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
                {(p?.distinct.length ?? 0) >= 30 && <p className="muted small">Showing the 30 most common values.</p>}
              </fieldset>
            )
          })}
          <div className="row end"><button className="btn primary" onClick={() => setStep(4)}>Next: matching</button></div>
        </section>
      )}

      {step === 4 && cols && (
        <section className="card form-col narrow">
          <label>The column that identifies a row
            <select value={key} onChange={(e) => setKey(e.target.value)}>
              <option value="">The name</option>
              {cols.headers.map((h) => <option key={h} value={h}>{h}{profiles[h]?.unique ? '' : ' (has repeats)'}</option>)}
            </select>
            <span className="muted small">Something that never changes for a row, such as an ID. It lets a later file update the same items, even after a rename.</span>
          </label>
          <fieldset className="plain">
            <legend>Find existing fact sheets by</legend>
            <div className="check-list">
              {mappedCols.filter((c) => c.field !== 'name').map((c) => (
                <label key={c.column} className="check">
                  <input type="checkbox" checked={match.includes(c.column)} onChange={(e) => setMatch(e.target.checked ? [...match, c.column] : match.filter((m) => m !== c.column))} />
                  <span>{c.column} ({fieldsByKey[c.field!]?.label ?? c.label ?? c.field})</span>
                </label>
              ))}
              <label className="check"><input type="checkbox" checked disabled /><span>The name, when nothing else matches</span></label>
            </div>
          </fieldset>
          <label className="check">
            <input type="checkbox" checked={complete} onChange={(e) => setComplete(e.target.checked)} />
            <span><strong>Each file is the full list.</strong> Fact sheets this import added that are missing from a later file are flagged as no longer seen.</span>
          </label>
          <div className="row end"><button className="btn primary" disabled={busy} onClick={loadPreview}>{busy ? 'Checking…' : 'Next: preview'}</button></div>
        </section>
      )}

      {step === 5 && preview && (
        <section className="card form-col">
          <div className="tiles">
            {([['create', 'new fact sheets'], ['update', 'with changes'], ['unchanged', 'already up to date'], ['skipped', 'left out']] as const).map(([k, label]) => (
              <div key={k} className="tile" style={{ borderTopColor: k === 'skipped' ? '#b8323f' : k === 'create' ? '#1e7a4f' : '#2559c4' }}>
                <span className="tile-num">{preview.counts[k]}</span><span className="tile-label">{label}</span>
              </div>
            ))}
          </div>
          {preview.related.map((r) => (
            <p key={r.type} className="muted">Relationships name {r.total} {(typeOf(r.type)?.plural ?? r.type).toLowerCase()}: {r.existing} in the register, {r.new} proposed as new.</p>
          ))}
          {preview.problemCount > 0 && (
            <details open={preview.problemCount <= 20}>
              <summary><strong>{preview.problemCount} value{preview.problemCount === 1 ? '' : 's'} to check</strong></summary>
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th>Row</th><th>Column</th><th>Value</th><th>What happens</th></tr></thead>
                  <tbody>
                    {(preview.problems ?? []).map((p, i) => <tr key={i}><td>{p.line}</td><td>{p.column}</td><td>{p.value}</td><td>{p.message}</td></tr>)}
                  </tbody>
                </table>
              </div>
            </details>
          )}
          <details>
            <summary>Rows ({preview.sample.length < preview.rows ? `first ${preview.sample.length} of ${preview.rows}` : preview.rows})</summary>
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Row</th><th>Name</th><th>What it proposes</th><th>Changes</th></tr></thead>
                <tbody>
                  {preview.sample.map((r) => (
                    <tr key={r.line}>
                      <td>{r.line}</td>
                      <td>{r.existing ? <Link to={`/fs/${type}/${r.existing}`}>{r.name}</Link> : r.name || <span className="muted">(none)</span>}</td>
                      <td>{({ create: 'A new fact sheet', update: 'Changes to this one', unchanged: 'Nothing: already up to date', skipped: 'Left out' } as Record<string, string>)[r.status]}</td>
                      <td className="small">{(r.changes ?? []).map((k) => fieldsByKey[k]?.label ?? k).join(', ')}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
          {newFields.length > 0 && <p className="muted">Sending adds {newFields.length} new field{newFields.length === 1 ? '' : 's'} to {typeDef?.label}: {newFields.map((c) => c.label || c.field).join(', ')}.</p>}
          <div className="row">
            <label>Name for this import
              <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} disabled={!!template} />
            </label>
            <button className="btn primary" disabled={busy || !displayName.trim()} onClick={send}>{busy ? 'Sending…' : template ? 'Send to the review queue (updates the earlier import)' : 'Send to the review queue'}</button>
          </div>
        </section>
      )}
    </div>
  )
}
