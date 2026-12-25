import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { get, post, put, type Doc } from '../api'
import { useApp } from '../context'
import { ErrorNote, Modal, TypeBadge } from '../components/ui'
import { fieldShown, type AdapterField, type Connection, type EnvSettings, type Manifest, type TestResult } from '../discoveryApi'
import { sealSecret, type Envelope } from '../seal'
import { CollectorStatus, JoinCode, NewCollectorForm, type Collector } from './admin/Collectors'

const STEPS = ['Where it runs', 'Prepare the source', 'Connect', 'Test', 'Preview', 'Schedule and review'] as const
const SCHEDULES: [string, string][] = [['', 'Only when I run it'], ['1h', 'Every hour'], ['6h', 'Every 6 hours'], ['24h', 'Daily'], ['168h', 'Weekly']]
const OPS = [['equals', 'is'], ['prefix', 'starts with'], ['suffix', 'ends with'], ['contains', 'contains'], ['regex', 'matches pattern']] as const

const slug = (s: string) => s.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').replace(/^[^a-z]+/, '').slice(0, 41)

function FieldInput({ f, value, onChange, secretSet }: { f: AdapterField; value: any; onChange: (v: any) => void; secretSet?: boolean }) {
  const id = 'f-' + f.key
  switch (f.type) {
    case 'bool':
      return <label className="check"><input id={id} type="checkbox" checked={!!value} onChange={(e) => onChange(e.target.checked)} /> {f.label}</label>
    case 'select':
      return <select id={id} value={value ?? f.default ?? ''} onChange={(e) => onChange(e.target.value)}>{(f.options ?? []).map((o) => <option key={o}>{o}</option>)}</select>
    case 'multiselect': {
      const cur: string[] = Array.isArray(value) ? value : (f.default ?? [])
      return <div className="check-list">{(f.options ?? []).map((o) => (
        <label key={o} className="check"><input type="checkbox" checked={cur.includes(o)} onChange={() => onChange(cur.includes(o) ? cur.filter((x) => x !== o) : [...cur, o])} /> {o}</label>
      ))}</div>
    }
    case 'number':
      return <input id={id} type="number" value={value ?? f.default ?? ''} onChange={(e) => onChange(e.target.value === '' ? undefined : Number(e.target.value))} />
    case 'textarea':
    case 'list':
      return <textarea id={id} rows={3} value={Array.isArray(value) ? value.join('\n') : value ?? ''} placeholder={f.placeholder} onChange={(e) => onChange(e.target.value)} />
    case 'mapping':
      return (
        <div>
          <textarea id={id} className="mono" rows={12} value={value ?? ''} placeholder={f.placeholder} onChange={(e) => onChange(e.target.value)} spellCheck={false} />
          {f.placeholder && !value && <button type="button" className="btn small ghost" onClick={() => onChange(f.placeholder)}>Start from the example</button>}
        </div>
      )
    case 'secret':
      return <input id={id} type="password" autoComplete="new-password" value={value ?? ''} onChange={(e) => onChange(e.target.value)}
        placeholder={secretSet ? 'Set: leave blank to keep it' : ''} />
    case 'importPlan':
      return value
        ? <p className="small muted">Columns mapped with Data → Import. To change the mapping, import the file there again: it is recognised and its mapping reused.</p>
        : <p className="small muted">Not set. Data → Import maps a spreadsheet's columns for you.</p>
    case 'file':
      return (
        <div>
          <input id={id} type="file" accept=".xlsx,.xlsm,.csv,.tsv,.txt,.json,.yaml,.yml" onChange={async (e) => {
            const file = e.target.files?.[0]
            if (!file) return
            if (file.size > 15 * 1024 * 1024) return alert('The file is larger than 15 MB')
            const binary = /\.xls[xm]$/i.test(file.name)
            let text: string
            if (binary) {
              const bytes = new Uint8Array(await file.arrayBuffer())
              let s = ''
              for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
              text = 'base64:' + btoa(s)
            } else {
              text = await file.text()
            }
            onChange({ name: file.name, text })
          }} />
          {value?.name && <p className="small muted">{value.name} · {Math.ceil(value.text.length / 1024)} KB</p>}
        </div>
      )
    default:
      return <input id={id} type={f.type === 'url' ? 'url' : 'text'} value={value ?? ''} placeholder={f.placeholder} onChange={(e) => onChange(e.target.value)} />
  }
}

// YAML for the standalone collector, for "configure as code".
function asCode(m: Manifest, name: string, display: string, schedule: string, values: Record<string, any>) {
  const q = (v: any) => JSON.stringify(v)
  const lines = ['taisclann:', '  url: https://taisclann:8443', '  tokenFile: /run/secrets/collector_token', '  caFile: /run/secrets/taisclann-ca.crt', 'connections:',
    `  - name: ${name}`, `    displayName: ${q(display)}`, `    adapter: ${m.name}`]
  if (schedule) lines.push(`    schedule: ${schedule}`)
  lines.push('    settings:')
  for (const f of m.fields) {
    if (f.type === 'secret' || f.type === 'file' || values[f.key] === undefined || values[f.key] === '') continue
    const v = values[f.key]
    if (f.type === 'mapping' || (typeof v === 'string' && v.includes('\n'))) {
      lines.push(`      ${f.key}: |`)
      for (const l of String(v).split('\n')) lines.push('        ' + l)
    } else lines.push(`      ${f.key}: ${q(v)}`)
  }
  const secrets = m.fields.filter((f) => f.type === 'secret' && fieldShown(f, values))
  if (secrets.length) {
    lines.push('    secretFiles:')
    for (const f of secrets) lines.push(`      ${f.key}: /run/secrets/${name}_${f.key}`)
  }
  return lines.join('\n')
}

export default function ConnectWizard() {
  const { adapter: adapterName } = useParams()
  const [params] = useSearchParams()
  const editName = params.get('edit')
  const fromName = params.get('from')
  // From the set-up journey: starting values, and where to go afterwards.
  const prefill = params.get('prefill')
  const backTo = params.get('return') === 'setup' ? '/discovery/setup' : null
  const nav = useNavigate()
  const { types, can } = useApp()

  const [m, setM] = useState<Manifest | null>(null)
  const [existing, setExisting] = useState<Connection | null>(null)
  const [collectors, setCollectors] = useState<Collector[]>([])
  const [envs, setEnvs] = useState<Doc[]>([])
  const [step, setStep] = useState(0)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const [name, setName] = useState('')
  const [nameTouched, setNameTouched] = useState(false)
  const [display, setDisplay] = useState('')
  const [collectorId, setCollectorId] = useState('')
  const [values, setValues] = useState<Record<string, any>>({})
  const [secrets, setSecrets] = useState<Record<string, string>>({})
  const [newFile, setNewFile] = useState<{ name: string; text: string } | null>(null)
  const [env, setEnv] = useState<EnvSettings>({ mode: 'none', rules: [], useNaming: true })
  const [schedule, setSchedule] = useState('24h')
  const [autoApprove, setAutoApprove] = useState<Record<string, string>>({})
  const [trusted, setTrusted] = useState<Record<string, string[]>>({})
  const [test, setTest] = useState<TestResult | null>(null)
  const [addingCollector, setAddingCollector] = useState(false)
  const [joining, setJoining] = useState<{ c: Collector; code: string; exp: string } | null>(null)
  const [showCode, setShowCode] = useState(false)

  const loadCollectors = useCallback(() => get<{ items: Collector[] }>('/api/collectors').then((r) => setCollectors(r.items)).catch(() => {}), [])
  useEffect(() => {
    get<{ items: Manifest[] }>('/api/adapters').then((r) => {
      const found = r.items.find((a) => a.name === adapterName)
      if (!found) return setError('Unknown adapter ' + adapterName)
      setM(found)
      const defaults: Record<string, any> = {}
      for (const f of found.fields) if (f.default !== undefined) defaults[f.key] = f.default
      // Starting values, for the form's own fields only, and never secrets.
      const start: Record<string, any> = {}
      if (prefill && !editName && !fromName) {
        try {
          const p = JSON.parse(prefill) as Record<string, any>
          for (const f of found.fields) if (f.key in p && f.type !== 'secret') start[f.key] = p[f.key]
        } catch { /* ignore a malformed prefill */ }
      }
      setValues((v) => ({ ...defaults, ...start, ...v }))
      if (!editName && !fromName) { setDisplay(found.title); setName((n) => n || slug(found.title)) }
    }).catch((e) => setError(e.message))
    loadCollectors()
    get<{ items: Doc[] }>('/api/fs/environment?limit=500&sort=name').then((r) => setEnvs(r.items)).catch(() => {})
  }, [adapterName, editName, fromName, prefill, loadCollectors])
  useEffect(() => {
    const src = editName ?? fromName
    if (!src) return
    get<Connection>(`/api/connections/${src}`).then((c) => {
      const cfg = { ...(c.config ?? {}) }
      delete cfg.content
      delete cfg.contentBytes
      setValues((v) => ({ ...v, ...cfg }))
      setCollectorId(c.collectorId ?? '')
      if (c.environmentRule) setEnv({ ...{ mode: 'none' as const, rules: [], useNaming: true }, ...c.environmentRule, rules: c.environmentRule.rules ?? [] })
      setSchedule(c.schedule ?? '')
      setAutoApprove(c.autoApprove ?? {})
      setTrusted(c.authoritativeFields ?? {})
      if (editName) { setExisting(c); setName(c.name); setDisplay(c.displayName ?? c.name); setStep(2) }
      else { setDisplay((c.displayName ?? c.name) + ' (copy)'); setName(slug(c.name + '-copy')); setStep(0) }
    }).catch((e) => setError(e.message))
  }, [editName, fromName])

  const either = m?.runs === 'either'
  const managed: 'agent' | 'server' = either && values.source !== 'folder' ? 'server' : 'agent'
  const collector = collectors.find((c) => c.id === collectorId)
  const sealedTo = managed === 'agent' ? collector?.sealingKey : undefined
  const outTypes = useMemo(() => {
    const fromPreview = [...new Set((test?.preview ?? []).map((r) => r.type))]
    if (fromPreview.length) return fromPreview
    return m?.types.includes('any') ? [] : (m?.types ?? [])
  }, [test, m])
  const fieldsByType = useMemo(() => {
    const out: Record<string, string[]> = {}
    for (const r of test?.preview ?? []) out[r.type] = [...new Set([...(out[r.type] ?? []), ...Object.keys(r.data)])]
    return out
  }, [test])
  if (!m) return <div>{error ? <ErrorNote error={error} /> : <p className="muted">Loading…</p>}</div>

  const groups = [...new Set(m.fields.map((f) => f.group || 'Connection'))]
  const shown = m.fields.filter((f) => fieldShown(f, values))
  const setValue = (k: string, v: any) => setValues((cur) => ({ ...cur, [k]: v }))

  // Settings to send: file contents travel only when a new file was chosen.
  const config = () => {
    const out: Record<string, any> = {}
    for (const f of shown) {
      if (f.type === 'secret') continue
      if (f.type === 'file') {
        if (newFile) { out.content = newFile.text; out.fileName = newFile.name }
        continue
      }
      let v = values[f.key]
      if (f.type === 'list' && typeof v === 'string') v = v.split(/[\n,]/).map((x) => x.trim()).filter(Boolean)
      if (v !== undefined && v !== '') out[f.key] = v
    }
    if (!newFile && values.fileName && !('fileName' in out)) out.fileName = values.fileName
    return out
  }
  const sealed = async (): Promise<Record<string, Envelope>> => {
    const out: Record<string, Envelope> = {}
    for (const f of shown.filter((x) => x.type === 'secret')) {
      const v = secrets[f.key]
      if (!v) continue
      if (!sealedTo) throw new Error('Choose a collector that has joined: secrets are sealed to it')
      out[f.key] = await sealSecret(sealedTo, `conn:${name}/${f.key}`, v)
    }
    return out
  }
  const validName = /^[a-z][a-z0-9_-]{1,40}$/.test(name)
  const missing = shown.filter((f) => f.required && (f.type === 'secret'
    ? !secrets[f.key] && !(existing?.secretsSet?.includes(f.key) && existing.collectorId === collectorId)
    : f.type === 'file' ? !newFile && !existing?.config?.contentBytes : values[f.key] === undefined || values[f.key] === ''))
  const canTest = validName && missing.length === 0 && (managed === 'server' || collector?.status === 'online')

  const runTest = async () => {
    setBusy(true)
    setError(null)
    setTest(null)
    try {
      const body = { adapter: m.name, connection: name, managed, collectorId, config: config(), secrets: await sealed(), environmentRule: env, keepContent: !newFile && !!existing }
      let t = await post<TestResult>('/api/connection-tests', body)
      setTest(t)
      const started = Date.now()
      while (t.status !== 'done' && t.status !== 'timeout' && Date.now() - started < 150000) {
        await new Promise((r) => setTimeout(r, 1500))
        t = await get<TestResult>(`/api/connection-tests/${t.id}`)
        setTest(t)
      }
    } catch (e: any) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }
  const rePreview = async (next: EnvSettings) => {
    setEnv(next)
    if (test?.status === 'done') {
      try { setTest(await post<TestResult>(`/api/connection-tests/${test.id}/preview`, { environmentRule: next })) } catch { /* keep the old preview */ }
    }
  }
  const save = async () => {
    setBusy(true)
    setError(null)
    try {
      const body: Record<string, any> = {
        name, displayName: display, adapter: m.name, managed, collectorId: managed === 'agent' ? collectorId : '', config: config(),
        secrets: await sealed(), schedule: managed === 'agent' ? schedule : '', environmentRule: env, autoApprove, authoritativeFields: trusted,
        run: true, keepContent: !newFile,
      }
      if (existing) await put(`/api/connections/${existing.name}`, body)
      else await post('/api/connections', body)
      nav(backTo ?? `/discovery/connections/${name}`)
    } catch (e: any) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  const stepOK = [
    managed === 'server' || !!collectorId,
    true,
    validName && missing.length === 0,
    test?.status === 'done' && !test.error,
    true,
    true,
  ]

  return (
    <div>
      <p className="small">{backTo ? <Link to={backTo}>← Discovery set-up</Link> : <Link to="/discovery/connections">← Connections</Link>}</p>
      <div className="page-head">
        <div>
          <h1>{existing ? `Edit ${existing.displayName || existing.name}` : `Connect ${m.title}`}</h1>
          <p className="muted">{m.description}</p>
        </div>
      </div>
      <ol className="wizard-steps">
        {STEPS.map((s, i) => (
          <li key={s} className={(i === step ? 'on ' : '') + (i < step ? 'done' : '')}>
            <button disabled={i > step && !stepOK.slice(0, i).every(Boolean)} onClick={() => setStep(i)}>{i + 1}. {s}</button>
          </li>
        ))}
      </ol>
      <ErrorNote error={error} />

      {step === 0 && (
        <section className="card">
          {either && (
            <fieldset className="plain">
              <legend>Where is the data?</legend>
              <label className="check"><input type="radio" checked={values.source !== 'folder'} onChange={() => setValue('source', 'upload')} /> I'll upload a file: Taisclann reads it, no collector needed</label>
              <label className="check"><input type="radio" checked={values.source === 'folder'} onChange={() => setValue('source', 'folder')} /> A collector reads files from a folder on each run</label>
            </fieldset>
          )}
          {managed === 'agent' && (
            <>
              <h3>Collector</h3>
              <p className="muted small">The collector must be able to reach the source. Secrets you enter are sealed to it, so only it can read them.</p>
              <div className="pick-cards">
                {collectors.map((c) => (
                  <button key={c.id} className={'pick-card' + (collectorId === c.id ? ' on' : '')} onClick={() => setCollectorId(c.id)} disabled={c.status === 'disabled'}>
                    <strong>{c.name}</strong> <CollectorStatus c={c} />
                    <span className="small muted">{c.zone || 'No zone given'} · {c.connections.length} connection{c.connections.length === 1 ? '' : 's'}</span>
                  </button>
                ))}
                {can('collectors:manage') && <button className="pick-card add" onClick={() => setAddingCollector(true)}>＋ New collector<span className="small muted">for another network</span></button>}
              </div>
              {collectors.length === 0 && !can('collectors:manage') && <p className="note">No collectors yet. Ask an administrator to add one.</p>}
              {collector && collector.status !== 'online' && <p className="note">This collector is {collector.status === 'awaiting' ? 'waiting to join' : 'offline'}: you can set up the connection, but testing needs it online.</p>}
              {existing && existing.collectorId && collectorId !== existing.collectorId && <p className="note">Moving to another collector: enter the secrets again, as they are sealed to each collector.</p>}
            </>
          )}
          <div className="modal-foot"><button className="btn primary" disabled={!stepOK[0]} onClick={() => setStep(1)}>Next</button></div>
        </section>
      )}

      {step === 1 && (
        <section className="card">
          {(m.permissions?.length ?? 0) === 0 && (m.setup?.length ?? 0) === 0 ? <p>Nothing to prepare in the source for this adapter.</p> : (
            <>
              <p>Ask the source system's administrator for read-only access with exactly these permissions:</p>
              <ul>{m.permissions?.map((p) => <li key={p.name}><strong>{p.name}</strong>: {p.detail}</li>)}</ul>
              <button className="btn small" onClick={() => void navigator.clipboard?.writeText(
                `Taisclann (our IT estate register) needs read-only access to ${m.title} to discover what we run.\n\nPermissions:\n` +
                (m.permissions ?? []).map((p) => `- ${p.name}: ${p.detail}`).join('\n') +
                (m.setup?.length ? '\n\n' + m.setup.map((s) => `${s.title}:\n${s.body}`).join('\n\n') : ''))}>Copy as a request</button>
              {m.setup?.map((s) => (
                <div key={s.title}>
                  <h3>{s.title}</h3>
                  <pre className={'code' + (s.body.split('\n').length > 30 ? ' code-long' : '')}>{s.body}</pre>
                  <button className="btn small ghost" onClick={() => void navigator.clipboard?.writeText(s.body)}>Copy</button>
                  {/\.ps1\b/.test(s.title) && (
                    <button className="btn small ghost" onClick={() => {
                      const a = document.createElement('a')
                      a.href = URL.createObjectURL(new Blob([s.body], { type: 'text/plain' }))
                      a.download = s.title.split(':')[0].trim()
                      a.click()
                      URL.revokeObjectURL(a.href)
                    }}>Download {s.title.split(':')[0].trim()}</button>
                  )}
                </div>
              ))}
            </>
          )}
          <div className="modal-foot">
            <button className="btn" onClick={() => setStep(0)}>Back</button>
            <button className="btn primary" onClick={() => setStep(2)}>Next</button>
          </div>
        </section>
      )}

      {step === 2 && (
        <section className="card">
          <div className="grid2">
            <label>Display name<input id="display-name" value={display} onChange={(e) => { setDisplay(e.target.value); if (!nameTouched && !existing) setName(slug(e.target.value)) }} /></label>
            <label>Connection name
              <input id="connection-name" value={name} disabled={!!existing} onChange={(e) => { setName(e.target.value); setNameTouched(true) }} placeholder="vcenter-london" />
              <span className="help">Lower-case letters, digits and dashes. Fact sheets record it as their source.{!validName && name && <strong className="missing"> Not valid.</strong>}</span>
            </label>
          </div>
          {groups.map((g) => {
            const fs = shown.filter((f) => (f.group || 'Connection') === g && f.key !== 'source')
            if (fs.length === 0) return null
            const body = fs.map((f) => (
              <div key={f.key} className="field">
                {f.type !== 'bool' && <label htmlFor={'f-' + f.key}>{f.label}{f.required && <span className="req"> *</span>}</label>}
                <FieldInput f={f} value={f.type === 'secret' ? secrets[f.key] : f.type === 'file' ? newFile : values[f.key]}
                  secretSet={existing?.secretsSet?.includes(f.key) && existing.collectorId === collectorId}
                  onChange={(v) => f.type === 'secret' ? setSecrets({ ...secrets, [f.key]: v }) : f.type === 'file' ? (setNewFile(v), setValue('fileName', v?.name)) : setValue(f.key, v)} />
                {f.help && <span className="help">{f.help}</span>}
              </div>
            ))
            return g === 'Advanced'
              ? <details key={g} className="field-group"><summary>Advanced</summary>{body}</details>
              : <div key={g} className="field-group"><h3>{g}</h3>{body}</div>
          })}
          {existing?.config?.contentBytes !== undefined && !newFile && <p className="muted small">The uploaded file ({existing.config.fileName}) is kept unless you choose another.</p>}
          {missing.length > 0 && <p className="muted small">Still needed: {missing.map((f) => f.label).join(', ')}</p>}
          <div className="modal-foot">
            <button className="btn ghost" onClick={() => setShowCode(true)}>Configure as code instead</button>
            <button className="btn" onClick={() => setStep(1)}>Back</button>
            <button className="btn primary" disabled={!stepOK[2]} onClick={() => { setStep(3); if (canTest) void runTest() }}>Test the connection</button>
          </div>
        </section>
      )}

      {step === 3 && (
        <section className="card">
          {!canTest && managed === 'agent' && collector?.status !== 'online' && <p className="note">The collector is not online, so the connection cannot be tested. Start it, or save without testing.</p>}
          {busy && <p role="status">Testing{managed === 'agent' ? ` on ${collector?.name}` : ''}… {test?.status === 'pending' && 'waiting for the collector to pick it up'}</p>}
          {test?.checks && (
            <ul className="checks">{test.checks.map((c, i) => <li key={i} className={c.ok ? 'ok' : 'fail'}><span aria-hidden>{c.ok ? '✓' : '✗'}</span> <strong>{c.name}</strong> {c.detail && <span className="muted small">{c.detail}</span>}</li>)}</ul>
          )}
          {test?.error && <div className="note error">{test.error}</div>}
          {test?.status === 'done' && !test.error && <p>Found {test.preview?.length ?? 0} sample item{test.preview?.length === 1 ? '' : 's'}.</p>}
          <div className="modal-foot">
            <button className="btn" onClick={() => setStep(2)}>Back</button>
            <button className="btn" disabled={busy || !canTest} onClick={runTest}>Test again</button>
            {!stepOK[3] && <button className="btn ghost" onClick={() => setStep(5)}>Save without testing</button>}
            <button className="btn primary" disabled={!stepOK[3]} onClick={() => setStep(4)}>Next</button>
          </div>
        </section>
      )}

      {step === 4 && (
        <section className="card">
          <h3>Environments</h3>
          <div className="seg">
            {([['none', 'Do not set'], ['fixed', 'One environment for everything'], ['rules', 'Work it out per item']] as const).map(([k, l]) => (
              <label key={k} className="check"><input type="radio" checked={env.mode === k} onChange={() => rePreview({ ...env, mode: k })} /> {l}</label>
            ))}
          </div>
          {env.mode !== 'none' && (
            <div className="env-rules">
              {env.mode === 'rules' && (
                <>
                  {env.rules.map((r, i) => (
                    <div key={i} className="rule-row">
                      <span>If</span>
                      <input value={r.field} placeholder="field, e.g. folder" aria-label="Field" onChange={(e) => { const rules = [...env.rules]; rules[i] = { ...r, field: e.target.value }; setEnv({ ...env, rules }) }} onBlur={() => rePreview(env)} />
                      <select value={r.op} aria-label="Operator" onChange={(e) => { const rules = [...env.rules]; rules[i] = { ...r, op: e.target.value as any }; rePreview({ ...env, rules }) }}>{OPS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
                      <input value={r.value} placeholder="value, e.g. /Prod/" aria-label="Value" onChange={(e) => { const rules = [...env.rules]; rules[i] = { ...r, value: e.target.value }; setEnv({ ...env, rules }) }} onBlur={() => rePreview(env)} />
                      <span>then</span>
                      <select value={r.environment} aria-label="Environment" onChange={(e) => { const rules = [...env.rules]; rules[i] = { ...r, environment: e.target.value }; rePreview({ ...env, rules }) }}>
                        <option value="">choose…</option>{envs.map((e) => <option key={e.id} value={e.id}>{e.data.name}</option>)}
                      </select>
                      <button className="icon-btn" aria-label="Remove rule" onClick={() => rePreview({ ...env, rules: env.rules.filter((_, j) => j !== i) })}>×</button>
                    </div>
                  ))}
                  <button className="btn small ghost" onClick={() => setEnv({ ...env, rules: [...env.rules, { field: 'name', op: 'contains', value: '', environment: '' }] })}>＋ Rule</button>
                  <label className="check"><input type="checkbox" checked={env.useNaming} onChange={(e) => rePreview({ ...env, useNaming: e.target.checked })} /> Also use environment codes in names (your naming convention, e.g. <code>lon-prd-web-01</code>)</label>
                </>
              )}
              <label className="inline">{env.mode === 'fixed' ? 'Environment' : 'Otherwise'}
                <select value={env.environment ?? ''} onChange={(e) => rePreview({ ...env, environment: e.target.value })}>
                  <option value="">{env.mode === 'fixed' ? 'choose…' : 'leave unknown (reviewers decide)'}</option>
                  {envs.map((e) => <option key={e.id} value={e.id}>{e.data.name}</option>)}
                </select>
              </label>
              {envs.length === 0 && <p className="muted small">No environments yet: add them under <Link to="/environments">Environments &amp; DNS</Link>.</p>}
            </div>
          )}
          <h3>Sample</h3>
          {(test?.preview?.length ?? 0) === 0 ? <p className="muted">No sample: test the connection to see what it would find.</p> : (
            <div className="table-wrap">
              <table className="table compact">
                <thead><tr><th>Item</th><th>Would be</th>{env.mode !== 'none' && <th>Environment</th>}<th>Attributes</th></tr></thead>
                <tbody>
                  {test!.preview!.map((r) => (
                    <tr key={r.type + r.key}>
                      <td><TypeBadge type={r.type} small /> {r.name}{r.problem && <div className="small missing">{r.problem}</div>}</td>
                      <td>{r.proposal === 'link' ? <>linked to <Link to={`/fs/${r.type}/${r.candidateId}`}>{r.candidateName}</Link></> : 'new'}</td>
                      {env.mode !== 'none' && <td>{r.environmentName ?? <strong className="missing">unknown</strong>}</td>}
                      <td className="small muted">{Object.keys(r.data).filter((k) => k !== 'name').slice(0, 6).join(', ')}{Object.keys(r.data).length > 7 ? '…' : ''}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="modal-foot">
            <button className="btn" onClick={() => setStep(3)}>Back</button>
            <button className="btn primary" onClick={() => setStep(5)}>Next</button>
          </div>
        </section>
      )}

      {step === 5 && (
        <section className="card">
          {managed === 'agent' ? (
            <label className="inline">Run
              <select value={schedule} onChange={(e) => setSchedule(e.target.value)}>{SCHEDULES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
            </label>
          ) : <p className="muted">Taisclann reads the file when you save, and again whenever you upload a new one.</p>}
          <h3>Review</h3>
          <p className="muted small">Start by reviewing everything. Once a few runs look right, approve matched items automatically, and trust this source for the fields it knows best.</p>
          <table className="table compact">
            <thead><tr><th>Type</th><th>Approve automatically</th><th>Trusted for (may overwrite values people set)</th></tr></thead>
            <tbody>
              {(outTypes.length ? outTypes : types.map((t) => t.key).slice(0, 0)).map((t) => (
                <tr key={t}>
                  <td>{types.find((x) => x.key === t)?.label ?? t}</td>
                  <td><select value={autoApprove[t] ?? 'never'} onChange={(e) => setAutoApprove({ ...autoApprove, [t]: e.target.value })}>
                    <option value="never">Never</option><option value="matched">Matched items</option><option value="all">All items</option></select></td>
                  <td><input value={(trusted[t] ?? []).join(', ')} placeholder={(fieldsByType[t] ?? []).filter((k) => k !== 'name').slice(0, 3).join(', ')}
                    onChange={(e) => setTrusted({ ...trusted, [t]: e.target.value.split(',').map((x) => x.trim()).filter(Boolean) })} /></td>
                </tr>
              ))}
              {outTypes.length === 0 && <tr><td colSpan={3} className="muted">Test the connection to choose per type; you can change this later.</td></tr>}
            </tbody>
          </table>
          <div className="modal-foot">
            <button className="btn ghost" onClick={() => setShowCode(true)}>Configure as code instead</button>
            <button className="btn" onClick={() => setStep(4)}>Back</button>
            <button className="btn primary" disabled={busy || !validName || missing.length > 0} onClick={save}>{existing ? 'Save and run' : 'Save and run now'}</button>
          </div>
        </section>
      )}

      {addingCollector && (
        <Modal title="Add a collector" onClose={() => setAddingCollector(false)}>
          <NewCollectorForm onCreated={(c, code, exp) => { setAddingCollector(false); setJoining({ c, code, exp }); setCollectorId(c.id); void loadCollectors() }} />
        </Modal>
      )}
      {joining && (
        <Modal title={`Join ${joining.c.name}`} onClose={() => { setJoining(null); void loadCollectors() }} wide>
          <JoinCode collector={joining.c} code={joining.code} expiresAt={joining.exp} onJoined={() => void loadCollectors()} />
          <div className="modal-foot"><button className="btn primary" onClick={() => { setJoining(null); void loadCollectors() }}>Continue</button></div>
        </Modal>
      )}
      {showCode && (
        <Modal title="Configure as code" onClose={() => setShowCode(false)} wide>
          <p>Run this connection from a configuration file instead, for locked-down networks or to keep settings in Git. Taisclann then shows its runs, but its settings live in the file.</p>
          <ol>
            <li>Create a service account with the <strong>Discovery collector</strong> role and an API token under <Link to="/admin/tokens">API tokens</Link>; save the token as <code>collector-secrets/collector_token</code>.</li>
            <li>Copy Taisclann's certificate: <code>docker compose cp taisclann:/data/tls/self-signed.crt collector-secrets/taisclann-ca.crt</code></li>
            <li>Save each secret in its own file under <code>collector-secrets/</code>, as named below. Keep this folder apart from <code>secrets/</code>, which holds the database key.</li>
            <li>Save this as <code>collector.yaml</code>:</li>
          </ol>
          <pre className="code">{asCode(m, name || 'my-connection', display, managed === 'agent' ? schedule : '', values)}</pre>
          <p>Then check it and run it:</p>
          <pre className="code">{`docker run --rm --network taisclann_default --entrypoint taisclann-collector \\
  -v "$PWD/collector.yaml:/etc/taisclann/collector.yaml:ro" -v "$PWD/collector-secrets:/run/secrets:ro" \\
  taisclann:local standalone -check
docker run -d --name taisclann-standalone --restart unless-stopped --network taisclann_default \\
  --read-only --cap-drop ALL --security-opt no-new-privileges --entrypoint taisclann-collector \\
  -v "$PWD/collector.yaml:/etc/taisclann/collector.yaml:ro" -v "$PWD/collector-secrets:/run/secrets:ro" \\
  taisclann:local standalone`}</pre>
          <div className="modal-foot"><button className="btn" onClick={() => void navigator.clipboard?.writeText(asCode(m, name || 'my-connection', display, schedule, values))}>Copy the YAML</button></div>
        </Modal>
      )}
    </div>
  )
}
