import { Fragment, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, get } from '../api'
import { useApp } from '../context'
import IntentPanel, { Path, type Ref, type Step } from '../components/IntentPanel'
import { ErrorNote, Severity, TypeBadge } from '../components/ui'

// Ask: questions about the estate, answered from the intent graph. The
// questions are the MCP server's tools, so assistants and this page give the
// same answers; no AI model is involved and nothing leaves Taisclann.

interface Question { name: string; title: string; description: string }
interface Rule { rule: string; title: string; open: number }
interface Picked { type: string; id: string; name: string }

const SENTENCES: Record<string, { label: string; ask: string }> = {
  impact: { label: 'What is affected if this fails?', ask: 'What is affected if … fails or changes?' },
  depends_on: { label: 'What does this need?', ask: 'What does … need to work?' },
  explain: { label: 'Why do we have this?', ask: 'Why do we have …, and what is at stake?' },
  who_owns: { label: 'Who should I call about this?', ask: 'Who owns …, and who owns what depends on it?' },
  findings: { label: 'Which risks reach this part of the organisation?', ask: 'Which open findings reach …?' },
  organisation: { label: 'What does this part of the organisation use?', ask: 'What does … use and own, including the levels below?' },
  estate_query: { label: 'Which of them depend on something?', ask: 'Which … depend on …?' },
}

const OWNER_LABELS: Record<string, string> = {
  businessOwner: 'Business owner', technicalOwner: 'Technical owner', dataOwner: 'Data owner', informationAssetOwner: 'Information asset owner',
}

export default function Ask() {
  const [params, setParams] = useSearchParams()
  const [meta, setMeta] = useState<{ questions: Question[]; findingRules: Rule[] } | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => { get<typeof meta>('/api/ask').then(setMeta).catch((e) => setError(e.message)) }, [])
  const q = params.get('q') || ''
  const choose = (name: string) => setParams({ q: name })
  if (error) return <ErrorNote error={error} />
  if (!meta) return <p className="muted">Loading…</p>
  const question = meta.questions.find((x) => x.name === q)
  return (
    <div className="ask">
      <div className="page-head">
        <h1>Ask</h1>
        <p className="muted">Questions about your estate, answered from what depends on what. The same questions work from AI assistants through the MCP server; here, nothing leaves Taisclann.</p>
      </div>
      <div className="ask-grid">
        <nav className="ask-questions" aria-label="Questions">
          {meta.questions.map((x) => (
            <button key={x.name} className={'ask-q' + (x.name === q ? ' on' : '')} onClick={() => choose(x.name)}>
              {SENTENCES[x.name]?.label ?? x.title}
            </button>
          ))}
        </nav>
        <div className="ask-answer">
          {!question ? (
            <section className="card"><p className="muted">Choose a question.</p></section>
          ) : (
            <QuestionPanel key={question.name} q={question} rules={meta.findingRules} params={params} setParams={setParams} />
          )}
        </div>
      </div>
    </div>
  )
}

function QuestionPanel({ q, rules, params, setParams }: { q: Question; rules: Rule[]; params: URLSearchParams; setParams: (p: Record<string, string>) => void }) {
  const picked: Picked | null = params.get('id') ? { type: params.get('type') || '', id: params.get('id') || '', name: params.get('name') || '' } : null
  const pick = (p: Picked | null) => setParams(p ? { q: q.name, type: p.type, id: p.id, name: p.name } : { q: q.name })
  const s = SENTENCES[q.name]
  return (
    <>
      <section className="card">
        <h2>{s?.ask ?? q.title}</h2>
        <p className="muted small">{q.description}</p>
        {q.name === 'estate_query' ? (
          <EstateForm rules={rules} params={params} setParams={setParams} />
        ) : q.name === 'findings' ? (
          <FindingsForm rules={rules} params={params} setParams={setParams} />
        ) : (
          <RecordPicker onlyType={q.name === 'organisation' ? 'organisation' : undefined} value={picked} onPick={pick} />
        )}
      </section>
      {picked && q.name === 'impact' && <IntentPanel type={picked.type} id={picked.id} show="impact" />}
      {picked && q.name === 'depends_on' && <IntentPanel type={picked.type} id={picked.id} show="needs" />}
      {picked && q.name === 'explain' && <Explain p={picked} />}
      {picked && q.name === 'who_owns' && <WhoOwns p={picked} />}
      {picked && q.name === 'organisation' && <OrganisationAnswer p={picked} />}
    </>
  )
}

// RecordPicker finds a record by name.
export function RecordPicker({ onlyType, value, onPick }: { onlyType?: string; value: Picked | null; onPick: (p: Picked | null) => void }) {
  const [text, setText] = useState('')
  const [hits, setHits] = useState<Picked[]>([])
  const seq = useRef(0)
  useEffect(() => {
    if (text.trim().length < 2) { setHits([]); return }
    const n = ++seq.current
    const p = new URLSearchParams({ q: text.trim() })
    if (onlyType) p.set('type', onlyType)
    const t = setTimeout(() => {
      get<Picked[]>(`/api/search?${p}`).then((h) => { if (n === seq.current) setHits(h.slice(0, 12)) }).catch(() => {})
    }, 200)
    return () => clearTimeout(t)
  }, [text, onlyType])
  if (value) {
    return (
      <div className="row ask-picked">
        <Link to={`/fs/${value.type}/${value.id}`} className="fs-link"><TypeBadge type={value.type} small /> {value.name}</Link>
        <button className="btn small" onClick={() => onPick(null)}>Change</button>
      </div>
    )
  }
  return (
    <div className="ask-picker">
      <input type="search" autoFocus placeholder={onlyType === 'organisation' ? 'A division, directorate, department or team…' : 'Search for a server, application, database…'}
        aria-label="Search for a record" value={text} onChange={(e) => setText(e.target.value)} />
      {hits.length > 0 && (
        <ul className="ask-hits" role="listbox">
          {hits.map((h) => (
            <li key={h.type + h.id}>
              <button role="option" aria-selected="false" onClick={() => { onPick(h); setText(''); setHits([]) }}><TypeBadge type={h.type} small /> {h.name}</button>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

function useAsk<T>(tool: string, args: Record<string, any> | null) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const key = JSON.stringify(args)
  useEffect(() => {
    if (!args) return
    setData(null); setError(null)
    api<T>('POST', `/api/ask/${tool}`, args).then(setData).catch((e) => setError(e.message))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tool, key])
  return { data, error }
}

function Refs({ refs, empty }: { refs: Ref[]; empty: string }) {
  if (!refs || refs.length === 0) return <p className="muted">{empty}</p>
  return (
    <ul className="ask-refs">
      {refs.map((r) => (
        <li key={r.type + r.id}>
          <Link to={`/fs/${r.type}/${r.id}`} className="fs-link"><TypeBadge type={r.type} small /> {r.name}</Link>
          {r.criticality && <span className="pill pill-crit">{r.criticality.split(' ')[0]}</span>}
          {r.level && <span className="muted small"> {r.level}</span>}
        </li>
      ))}
    </ul>
  )
}

function Explain({ p }: { p: Picked }) {
  const { data, error } = useAsk<any>('explain', { type: p.type, id: p.id })
  return (
    <>
      <IntentPanel type={p.type} id={p.id} />
      <section className="card">
        <h2>Open findings</h2>
        <ErrorNote error={error} />
        {!data ? <p className="muted">Loading…</p> : data.openFindings.length === 0 ? <p className="muted">None.</p> : (
          <ul className="ask-findings">
            {data.openFindings.map((f: any, i: number) => <li key={i}><Severity s={f.severity} /> <strong>{f.title}</strong> <span className="muted">{f.detail}</span></li>)}
          </ul>
        )}
      </section>
    </>
  )
}

function WhoOwns({ p }: { p: Picked }) {
  const { data, error } = useAsk<any>('who_owns', { type: p.type, id: p.id })
  if (error) return <ErrorNote error={error} />
  if (!data) return <p className="muted">Loading…</p>
  const own = Object.entries(data.owners as Record<string, string>)
  return (
    <section className="card">
      <h2>Who to involve</h2>
      {own.length === 0 ? <p className="muted">No owners are recorded for {p.name}.</p> : (
        <table className="table"><tbody>
          {own.map(([k, v]) => <tr key={k}><th scope="row">{OWNER_LABELS[k] ?? k}</th><td>{v}</td></tr>)}
        </tbody></table>
      )}
      <h3>Owning organisation</h3>
      <Refs refs={data.owningOrganisations} empty="None recorded." />
      <h3>Owners of what depends on it</h3>
      {data.ownersOfWhatDependsOnIt?.length ? <p>{data.ownersOfWhatDependsOnIt.join(', ')}</p> : <p className="muted">None recorded.</p>}
    </section>
  )
}

function FindingsTable({ list }: { list: any[] }) {
  if (list.length === 0) return <p className="muted">No open findings.</p>
  return (
    <div className="table-wrap">
      <table className="table">
        <thead><tr><th>Severity</th><th>Finding</th><th>On</th><th>What depends on it</th><th title="0 to 10">Stake</th></tr></thead>
        <tbody>
          {list.map((f, i) => (
            <tr key={i}>
              <td><Severity s={f.severity} /></td>
              <td className="break"><strong>{f.title}</strong><div className="muted small">{f.detail}</div></td>
              <td><Link to={`/fs/${f.record.type}/${f.record.id}`} className="fs-link"><TypeBadge type={f.record.type} small /> {f.record.name}</Link></td>
              <td className="break small">
                {f.affects ? <>
                  {f.affects.highestCriticality && <span className="pill pill-crit">{f.affects.highestCriticality.split(' ')[0]}</span>}
                  {f.affects.specialCategoryData && <span className="pill pill-special">Special category</span>}
                  {' '}{[...(f.affects.applications ?? []).slice(0, 4), ...(f.affects.organisations ?? []).slice(0, 3)].join(', ')}
                </> : <span className="muted">Nothing recorded</span>}
              </td>
              <td>{f.stake}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function FindingsForm({ rules, params, setParams }: { rules: Rule[]; params: URLSearchParams; setParams: (p: Record<string, string>) => void }) {
  const org: Picked | null = params.get('id') ? { type: 'organisation', id: params.get('id')!, name: params.get('name') || '' } : null
  const rule = params.get('rule') || ''
  const min = params.get('min') || 'low'
  const set = (o: Picked | null, r = rule, m = min) => {
    const p: Record<string, string> = { q: 'findings', rule: r, min: m }
    if (o) Object.assign(p, { type: 'organisation', id: o.id, name: o.name })
    setParams(p)
  }
  const { data, error } = useAsk<any>('findings', { organisation: org?.id ?? '', rule, minSeverity: min, limit: 200 })
  return (
    <>
      <div className="ask-form">
        <label>Part of the organisation (optional)<RecordPicker onlyType="organisation" value={org} onPick={(o) => set(o)} /></label>
        <label>Finding
          <select value={rule} onChange={(e) => set(org, e.target.value)}>
            <option value="">Any</option>
            {rules.map((r) => <option key={r.rule} value={r.rule}>{r.title} ({r.open})</option>)}
          </select>
        </label>
        <label>At least
          <select value={min} onChange={(e) => set(org, rule, e.target.value)}>
            {['info', 'low', 'medium', 'high'].map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
      </div>
      <ErrorNote error={error} />
      {!data ? <p className="muted">Loading…</p> : <>
        <p className="muted small">{data.total} open {data.total === 1 ? 'finding' : 'findings'}, ranked by what is at stake{data.total > data.findings.length ? `; the first ${data.findings.length} shown` : ''}.</p>
        <FindingsTable list={data.findings} />
      </>}
    </>
  )
}

function OrganisationAnswer({ p }: { p: Picked }) {
  const { can } = useApp()
  const { data, error } = useAsk<any>('organisation', { id: p.id })
  if (error) return <ErrorNote error={error} />
  if (!data) return <p className="muted">Loading…</p>
  return (
    <>
      <section className="card">
        <h2>{p.name}</h2>
        <div className="grid2">
          <div><h3>Part of</h3><Refs refs={data.partOf ?? []} empty="The top of the tree." /></div>
          <div><h3>Directly below{data.levelsBelow > 0 ? ` (${data.levelsBelow} in all)` : ''}</h3><Refs refs={data.below ?? []} empty="Nothing below it." /></div>
        </div>
      </section>
      <section className="card">
        <div className="grid2">
          <div><h3>Uses</h3><Refs refs={data.uses} empty="Nothing recorded as used by it or the levels below." /></div>
          <div><h3>Owns</h3><Refs refs={data.owns} empty="Nothing recorded as owned by it or the levels below." /></div>
        </div>
      </section>
      {can('findings:read') && <section className="card"><h2>Open findings that reach it</h2><FindingsTable list={data.openFindings} /></section>}
    </>
  )
}

// ---- estate query ------------------------------------------------------------

interface Cond { field: string; op: string; value: string }
interface Estate { find: string; criticality: string[]; dependsOnType: string; where: Cond[]; finding: string; orgId: string; orgName: string }

const OPS: [string, string][] = [['equals', 'is'], ['notEquals', 'is not'], ['contains', 'contains'], ['startsWith', 'starts with'],
  ['matches', 'matches the pattern'], ['empty', 'is empty'], ['notEmpty', 'is not empty']]

const FIND: [string, string][] = [['application', 'Applications'], ['saas', 'SaaS services'], ['business_capability', 'Business capabilities'],
  ['organisation', 'Parts of the organisation'], ['server', 'Servers'], ['database', 'Databases']]

const SINGULAR: Record<string, string> = { application: 'application', saas: 'SaaS service', business_capability: 'business capability',
  organisation: 'part of the organisation', server: 'server', database: 'database' }

const blank: Estate = { find: 'application', criticality: [], dependsOnType: 'server', where: [{ field: 'os', op: 'contains', value: '' }], finding: '', orgId: '', orgName: '' }

function EstateForm({ rules, params, setParams }: { rules: Rule[]; params: URLSearchParams; setParams: (p: Record<string, string>) => void }) {
  const { types, can } = useApp()
  const fromUrl = useMemo<Estate | null>(() => {
    try { return params.get('e') ? { ...blank, ...JSON.parse(params.get('e')!) } : null } catch { return null }
  }, [params])
  const [e, setE] = useState<Estate>(fromUrl ?? blank)
  const [asked, setAsked] = useState<Estate | null>(fromUrl)
  const depType = types.find((t) => t.key === e.dependsOnType)
  const fields = depType?.fields ?? []
  const upd = (patch: Partial<Estate>) => setE({ ...e, ...patch })
  const setCond = (i: number, patch: Partial<Cond>) => upd({ where: e.where.map((c, j) => (j === i ? { ...c, ...patch } : c)) })
  const run = () => {
    setAsked(e)
    setParams({ q: 'estate_query', e: JSON.stringify(e) })
  }
  const args = asked && {
    find: asked.find, criticality: asked.criticality, dependsOnType: asked.dependsOnType, finding: asked.finding, organisation: asked.orgId,
    where: asked.where.filter((c) => c.field && (c.value.trim() !== '' || c.op === 'empty' || c.op === 'notEmpty')),
  }
  const { data, error } = useAsk<any>('estate_query', args)
  return (
    <>
      <div className="ask-form estate">
        <label>Which
          <select value={e.find} onChange={(x) => upd({ find: x.target.value })}>
            {FIND.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          </select>
        </label>
        {(e.find === 'application' || e.find === 'saas') && (
          <fieldset className="ask-crit">
            <legend>Criticality (any if none ticked)</legend>
            {['C1', 'C2', 'C3', 'C4'].map((c) => (
              <label key={c} className="check"><input type="checkbox" checked={e.criticality.includes(c)}
                onChange={(x) => upd({ criticality: x.target.checked ? [...e.criticality, c] : e.criticality.filter((y) => y !== c) })} /> {c}</label>
            ))}
          </fieldset>
        )}
        <label>depend on
          <select value={e.dependsOnType} onChange={(x) => upd({ dependsOnType: x.target.value, where: [] })}>
            <option value="">anything</option>
            {types.map((t) => <option key={t.key} value={t.key}>{t.plural.toLowerCase()}</option>)}
          </select>
        </label>
        <div className="ask-conds">
          <span className="muted small">where</span>
          {e.where.map((c, i) => (
            <div key={i} className="ask-cond">
              <select aria-label="Field" value={c.field} onChange={(x) => setCond(i, { field: x.target.value })}>
                <option value="">Choose a field</option>
                {fields.map((f) => <option key={f.key} value={f.key}>{f.label}</option>)}
                {c.field && !fields.some((f) => f.key === c.field) && <option value={c.field}>{c.field}</option>}
              </select>
              <select aria-label="Comparison" value={c.op} onChange={(x) => setCond(i, { op: x.target.value })}>
                {OPS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
              </select>
              {c.op !== 'empty' && c.op !== 'notEmpty' && (
                fields.find((f) => f.key === c.field)?.options?.length ? (
                  <select aria-label="Value" value={c.value} onChange={(x) => setCond(i, { value: x.target.value })}>
                    <option value="" />
                    {fields.find((f) => f.key === c.field)!.options!.map((o) => <option key={o} value={o}>{o}</option>)}
                  </select>
                ) : <input aria-label="Value" value={c.value} onChange={(x) => setCond(i, { value: x.target.value })} placeholder="Value" />
              )}
              <button className="btn small" aria-label="Remove this condition" onClick={() => upd({ where: e.where.filter((_, j) => j !== i) })}>✕</button>
            </div>
          ))}
          <button className="btn small" onClick={() => upd({ where: [...e.where, { field: '', op: 'equals', value: '' }] })}>＋ Condition</button>
        </div>
        {can('findings:read') && (
          <label>with the open finding
            <select value={e.finding} onChange={(x) => upd({ finding: x.target.value })}>
              <option value="">(no finding needed)</option>
              {rules.map((r) => <option key={r.rule} value={r.rule}>{r.title} ({r.open})</option>)}
            </select>
          </label>
        )}
        <label>relied on by (optional)
          <RecordPicker onlyType="organisation" value={e.orgId ? { type: 'organisation', id: e.orgId, name: e.orgName } : null}
            onPick={(o) => upd({ orgId: o?.id ?? '', orgName: o?.name ?? '' })} />
        </label>
        <div><button className="btn primary" onClick={run}>Ask</button></div>
      </div>
      {asked && <>
        <ErrorNote error={error} />
        {!data && !error ? <p className="muted">Working it out…</p> : data && <EstateResults data={data} find={asked.find} />}
      </>}
    </>
  )
}

function EstateResults({ data, find }: { data: any; find: string }) {
  const plural = (FIND.find(([k]) => k === find)?.[1] ?? 'records').toLowerCase()
  const one = SINGULAR[find] ?? 'record'
  const m = data.matchedDependencies
  return (
    <div className="ask-results">
      <p className="muted small">
        {m} {m === 1 ? 'record matches' : 'records match'}; {data.total === 0 ? `no ${plural} depend` : data.total === 1 ? `1 ${one} depends` : `${data.total} ${plural} depend`} on {m === 1 ? 'it' : 'them'}
        {data.total > data.results.length ? `; the first ${data.results.length} shown` : ''}.
      </p>
      {data.results.map((h: any) => (
        <div key={h.type + h.id} className="ask-hit">
          <div>
            <Link to={`/fs/${h.type}/${h.id}`} className="fs-link"><TypeBadge type={h.type} small /> <strong>{h.name}</strong></Link>
            {h.criticality && <span className="pill pill-crit">{h.criticality}</span>}
            {h.dataClassification === 'Special category' && <span className="pill pill-special">Special category</span>}
          </div>
          <ul className="intent-paths">
            {h.because.map((b: { path: Step[]; findings?: string[] }, i: number) => (
              <Fragment key={i}>
                <Path steps={b.path} />
                {b.findings?.length ? <li className="muted small ask-note">{b.findings.join('; ')}</li> : null}
              </Fragment>
            ))}
          </ul>
          {h.more > 0 && <p className="muted small">and {h.more} more</p>}
        </div>
      ))}
    </div>
  )
}

