import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { get, put } from '../api'
import { useApp } from '../context'
import { ErrorNote } from '../components/ui'
import type { Manifest } from '../discoveryApi'
import { JoinCode, NewCollectorForm, type Collector } from './admin/Collectors'

// The discovery set-up journey: what you have, where collectors run, connect
// each source, a first review, review rules, done. Progress comes from the
// server, which works it out from what is really set up.

interface Tool { key: string; label: string; group: string; help?: string; adapter?: string }
interface JConn { name: string; displayName: string; lastRunStatus?: string; autoApprove: boolean }
interface PlanItem {
  tool: string; label: string; adapter?: string; title?: string; reason?: string; help?: string
  prefill?: Record<string, unknown>; status: 'todo' | 'connected' | 'running' | 'failed' | 'skipped' | 'unsupported'; connections: JConn[]
}
interface State { tools: string[]; skipped: string[]; reviewDone: boolean; rulesDone: boolean; completedAt?: string; dismissed: boolean }
interface Step { key: StepKey; title: string; done: boolean; needed?: boolean }
type StepKey = 'tools' | 'collectors' | 'connect' | 'review' | 'rules' | 'done'
export interface Journey {
  catalog: Tool[]; state: State; plan: PlanItem[]; steps: Step[]
  collectors: { total: number; online: number }; review: { pending: number; approved: number; conflicts: number }
}

const STATUS: Record<PlanItem['status'], [string, string]> = {
  todo: ['', 'To connect'], connected: ['warn', 'Connected, not run yet'], running: ['good', 'Running'],
  failed: ['bad', 'Last run failed'], skipped: ['', 'Skipped for now'], unsupported: ['', 'Not built in'],
}

export function journeyProgress(j: Journey) {
  return { done: j.steps.filter((s) => s.done).length, total: j.steps.length }
}

/** The card on the Discovery page until set-up is finished or hidden. */
export function SetupCard() {
  const [j, setJ] = useState<Journey | null>(null)
  useEffect(() => { get<Journey>('/api/discovery/setup').then(setJ).catch(() => {}) }, [])
  if (!j || j.state.completedAt || j.state.dismissed) return null
  const { done, total } = journeyProgress(j)
  const next = j.steps.find((s) => !s.done)
  return (
    <div className="card setup-card">
      <div>
        <h2>Set up discovery</h2>
        <p className="muted">{done === 0
          ? 'A guided start: tell Taisclann what tools you have, and it takes you through connecting them and your first review.'
          : `${done} of ${total} steps done.${next ? ` Next: ${next.title.toLowerCase()}.` : ''}`}</p>
        <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={total} aria-valuenow={done} aria-label={`${done} of ${total} steps done`}><span style={{ width: `${(done / total) * 100}%` }} /></div>
      </div>
      <Link className="btn primary" to="/discovery/setup">{done === 0 ? 'Start' : 'Continue'}</Link>
    </div>
  )
}

export default function DiscoverySetup() {
  const { can } = useApp()
  const canEdit = can('collectors:manage')
  const [params, setParams] = useSearchParams()
  const [j, setJ] = useState<Journey | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const load = useCallback(() => get<Journey>('/api/discovery/setup').then(setJ).catch((e) => setError(e.message)), [])
  useEffect(() => { void load() }, [load])

  const stepKey = (params.get('step') as StepKey | null) ?? j?.steps.find((s) => !s.done)?.key ?? 'done'
  const go = (k: StepKey) => { setParams({ step: k }); window.scrollTo(0, 0) }
  const save = async (patch: Partial<State>, then?: StepKey) => {
    if (!j) return
    setBusy(true); setError(null)
    try {
      setJ(await put<Journey>('/api/discovery/setup', { ...j.state, ...patch }))
      if (then) go(then)
    } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  if (!j) return <div><ErrorNote error={error} />{!error && <p className="muted">Loading…</p>}</div>
  const idx = Math.max(0, j.steps.findIndex((s) => s.key === stepKey))
  const nextKey = j.steps[idx + 1]?.key

  return (
    <div className="setup">
      <p className="small"><Link to="/discovery">← Discovery</Link></p>
      <div className="page-head">
        <div>
          <h1>Set up discovery</h1>
          <p className="muted">From the tools you have to discovery running and your first review. You can leave at any point and pick up where you left off.</p>
        </div>
        {canEdit && !j.state.completedAt && !j.state.dismissed && (
          <button className="btn ghost" disabled={busy} onClick={() => save({ dismissed: true })}>Hide this guide</button>
        )}
      </div>
      {!canEdit && <p className="note">You can follow the set-up, but only people who manage collectors can change it.</p>}
      {j.state.dismissed && !j.state.completedAt && canEdit && (
        <p className="note">This guide is hidden from the Discovery page. <button className="btn small" onClick={() => save({ dismissed: false })}>Show it again</button></p>
      )}
      <ol className="steps" aria-label="Steps">
        {j.steps.map((s) => (
          <li key={s.key} className={(s.key === stepKey ? 'on ' : '') + (s.done ? 'done' : '')}>
            <button type="button" className="linkish" onClick={() => go(s.key)} aria-current={s.key === stepKey ? 'step' : undefined}>
              {s.title}{s.done && <span className="tick" aria-label="done"> ✓</span>}
            </button>
          </li>
        ))}
      </ol>
      <ErrorNote error={error} />
      <section className="card setup-step">
        {stepKey === 'tools' && <ToolsStep j={j} canEdit={canEdit} busy={busy} onSave={(tools) => save({ tools }, 'collectors')} />}
        {stepKey === 'collectors' && <CollectorsStep j={j} canEdit={canEdit} reload={load} />}
        {stepKey === 'connect' && <ConnectStep j={j} canEdit={canEdit} busy={busy} onSkip={(tool, skip) => save({ skipped: skip ? [...j.state.skipped, tool] : j.state.skipped.filter((t) => t !== tool) })} />}
        {stepKey === 'review' && <ReviewStep j={j} canEdit={canEdit} busy={busy} onDone={() => save({ reviewDone: true }, 'rules')} />}
        {stepKey === 'rules' && <RulesStep j={j} canEdit={canEdit} busy={busy} reload={load} onDone={() => save({ rulesDone: true }, 'done')} />}
        {stepKey === 'done' && <DoneStep j={j} canEdit={canEdit} busy={busy} onFinish={() => save({ completedAt: new Date().toISOString(), dismissed: false })} />}
        {stepKey !== 'done' && stepKey !== 'tools' && nextKey && (
          <div className="setup-nav">
            <button className="btn" onClick={() => go(j.steps[idx - 1].key)}>Back</button>
            <button className="btn" onClick={() => go(nextKey)}>Next: {j.steps[idx + 1].title}</button>
          </div>
        )}
      </section>
    </div>
  )
}

function ToolsStep({ j, canEdit, busy, onSave }: { j: Journey; canEdit: boolean; busy: boolean; onSave: (t: string[]) => void }) {
  const [chosen, setChosen] = useState<string[]>(j.state.tools)
  const groups = useMemo(() => [...new Set(j.catalog.map((t) => t.group))], [j.catalog])
  const toggle = (k: string) => setChosen((c) => c.includes(k) ? c.filter((x) => x !== k) : [...c, k])
  return (
    <div>
      <h2>What do you have?</h2>
      <p className="muted">Tick the tools your organisation uses. Taisclann recommends what to connect for each, and in which order. You can change this later.</p>
      <div className="tool-groups">
        {groups.map((g) => (
          <fieldset key={g}>
            <legend>{g}</legend>
            {j.catalog.filter((t) => t.group === g).map((t) => (
              <label key={t.key} className="check tool">
                <input type="checkbox" checked={chosen.includes(t.key)} disabled={!canEdit} onChange={() => toggle(t.key)} />
                <span><strong>{t.label}</strong>{t.help && <span className="muted small"> {t.help}</span>}</span>
              </label>
            ))}
          </fieldset>
        ))}
      </div>
      <p className="muted small">Using something that isn't listed? Choose <em>Another CMDB or asset tool with an API</em>, or <em>Spreadsheets or exports</em> for anything you can export.</p>
      {canEdit && <div className="setup-nav"><span /><button className="btn primary" disabled={busy || chosen.length === 0} onClick={() => onSave(chosen)}>Save and continue</button></div>}
    </div>
  )
}

function CollectorsStep({ j, canEdit, reload }: { j: Journey; canEdit: boolean; reload: () => void }) {
  const needed = j.steps.find((s) => s.key === 'collectors')?.needed
  const [joining, setJoining] = useState<{ c: Collector; code: string; exp: string } | null>(null)
  return (
    <div>
      <h2>Where collectors run</h2>
      {!needed ? (
        <p>Your sources are all spreadsheets you upload, which Taisclann reads itself, so you don't need a collector. If you add an API source later, come back to this step.</p>
      ) : (
        <>
          <p>A <strong>collector</strong> is a small agent that reads your sources and sends what it finds to Taisclann. It only connects out, and the secrets you give it in the browser are sealed so that only it can read them.</p>
          <ul>
            <li><strong>One beside Taisclann</strong> is enough for cloud services and SaaS reached over the internet: Entra ID, Intune, Jamf, ServiceNow, Lansweeper and Steampipe running on the same host.</li>
            <li><strong>One more for each private network</strong> that holds a source Taisclann can't reach, such as an on-premises CMDB or a Steampipe in another account.</li>
          </ul>
          <p className={j.collectors.online > 0 ? 'note good' : 'note'}>
            {j.collectors.total === 0 ? 'No collectors yet.' : `${j.collectors.online} of ${j.collectors.total} collector${j.collectors.total === 1 ? '' : 's'} online.`}{' '}
            <Link to="/agents/collectors">Manage collectors</Link>
          </p>
          {canEdit && (joining
            ? <JoinCode collector={joining.c} code={joining.code} expiresAt={joining.exp} onJoined={() => reload()} />
            : <details className="add-collector" open={j.collectors.total === 0}>
                <summary>Add a collector</summary>
                <NewCollectorForm onCreated={(c, code, exp) => setJoining({ c, code, exp })} />
              </details>)}
        </>
      )}
    </div>
  )
}

function connectLink(it: PlanItem) {
  const q = new URLSearchParams({ return: 'setup' })
  if (it.prefill) q.set('prefill', JSON.stringify(it.prefill))
  return `/discovery/connect/${it.adapter}?${q}`
}

function ConnectStep({ j, canEdit, busy, onSkip }: { j: Journey; canEdit: boolean; busy: boolean; onSkip: (tool: string, skip: boolean) => void }) {
  if (j.plan.length === 0) return <p>Choose your tools first, in <em>What you have</em>.</p>
  // Tools sharing an adapter (Steampipe for each cloud) share a connection.
  const seen = new Set<string>()
  return (
    <div>
      <h2>Connect your sources</h2>
      <p className="muted">In the recommended order: identity first, as it's quick and finds most applications, then devices, cloud, inventory and the CMDB, with spreadsheets last to fill the gaps. Each opens the usual set-up wizard, with a live test and a preview, and brings you back here.</p>
      <ol className="plan">
        {j.plan.map((it) => {
          const [cls, label] = STATUS[it.status]
          const shared = it.adapter && seen.has(it.adapter) && it.adapter === 'steampipe'
          if (it.adapter) seen.add(it.adapter)
          return (
            <li key={it.tool} className={'plan-item ' + it.status}>
              <div className="plan-main">
                <div className="plan-head"><strong>{it.label}</strong><span className={'status-pill ' + cls}>{label}</span></div>
                {it.reason && <p className="small">{it.reason}{it.title && it.title !== it.label && <span className="muted"> Uses the {it.title} adapter.</span>}</p>}
                {it.help && <p className="small muted">{it.help}</p>}
                {shared && it.status === 'todo' && <p className="small muted">You can add these presets to the Steampipe connection above, or connect it separately.</p>}
                {it.connections.length > 0 && (
                  <p className="small">{it.connections.map((c, i) => <span key={c.name}>{i > 0 && ', '}<Link to={`/discovery/connections/${c.name}`}>{c.displayName}</Link></span>)}</p>
                )}
              </div>
              {canEdit && it.adapter && (
                <div className="plan-actions">
                  <Link className={'btn small' + (it.status === 'todo' ? ' primary' : '')} to={connectLink(it)}>{it.connections.length ? 'Connect another' : 'Connect'}</Link>
                  {it.status === 'todo' && <button className="btn small ghost" disabled={busy} onClick={() => onSkip(it.tool, true)}>Skip for now</button>}
                  {it.status === 'skipped' && <button className="btn small ghost" disabled={busy} onClick={() => onSkip(it.tool, false)}>Undo skip</button>}
                </div>
              )}
            </li>
          )
        })}
      </ol>
      <p className="muted small">A connection appears here once it's saved, and shows whether its last run worked.</p>
    </div>
  )
}

function ReviewStep({ j, canEdit, busy, onDone }: { j: Journey; canEdit: boolean; busy: boolean; onDone: () => void }) {
  const r = j.review
  return (
    <div>
      <h2>Your first review</h2>
      <p>Nothing discovery finds reaches the register until someone approves it. Each item proposes one of two things:</p>
      <ul>
        <li><strong>Link</strong>: it matches a fact sheet you already have, by serial number, cloud ID or name. Approving adds the source to that fact sheet and fills its empty fields, and never overwrites what a person entered.</li>
        <li><strong>Create</strong>: it is new. Approving creates a fact sheet, unless another source has created a match since, in which case it links instead.</li>
      </ul>
      <p>A good first pass: approve the linked items in bulk, then look through the new ones by type, and reject what doesn't belong in the register, such as test machines you don't want tracked.</p>
      <div className="figures">
        <div><span className="big-num">{r.pending}</span> to review</div>
        <div><span className="big-num">{r.approved}</span> approved</div>
        <div><span className="big-num">{r.conflicts}</span> changes to review</div>
      </div>
      {r.pending === 0 && r.approved === 0 && <p className="note">Nothing yet. Once a connection has run, its items appear here; a first run usually takes a few minutes.</p>}
      <p><Link className="btn primary" to="/discovery?view=pending">Open the review queue</Link>{r.conflicts > 0 && <> <Link className="btn" to="/discovery?view=conflicts">Changes to review</Link></>}</p>
      {canEdit && !j.steps.find((s) => s.key === 'review')?.done && (
        <p className="muted small">The step completes once everything is reviewed. <button className="btn small ghost" disabled={busy} onClick={onDone}>I've done my first review</button></p>
      )}
    </div>
  )
}

function RulesStep({ j, canEdit, busy, reload, onDone }: { j: Journey; canEdit: boolean; busy: boolean; reload: () => void; onDone: () => void }) {
  const [adapters, setAdapters] = useState<Manifest[]>([])
  const [error, setError] = useState<string | null>(null)
  const [local, setLocal] = useState<Record<string, boolean>>({}) // shown at once, while saving
  useEffect(() => { get<{ items: Manifest[] }>('/api/adapters').then((r) => setAdapters(r.items)).catch(() => {}) }, [])
  const conns = j.plan.flatMap((it) => it.connections.map((c) => ({ ...c, adapter: it.adapter! })))
    .filter((c, i, all) => all.findIndex((x) => x.name === c.name) === i)
  const setAuto = async (c: JConn & { adapter: string }, on: boolean) => {
    const types = adapters.find((a) => a.name === c.adapter)?.types ?? []
    const map: Record<string, string> = {}
    for (const t of types) if (t !== 'any') map[t] = on ? 'matched' : 'never'
    setLocal((l) => ({ ...l, [c.name]: on })); setError(null)
    try { await put(`/api/connections/${c.name}`, { autoApprove: map }); reload() } catch (e) {
      setLocal((l) => ({ ...l, [c.name]: !on })); setError((e as Error).message)
    }
  }
  return (
    <div>
      <h2>Review rules</h2>
      <p>Once you trust a source, let it keep the register up to date with less review:</p>
      <ul>
        <li><strong>Approve automatically when it matches</strong>: items that match an existing fact sheet are linked without review. New items still wait for a person.</li>
        <li><strong>Trusted for a field</strong>: a source you trust for a field (the CMDB for owners, say) updates it even where a person entered a value. Set this on each connection's page, under <em>Review</em>.</li>
      </ul>
      <ErrorNote error={error} />
      {conns.length === 0 ? <p className="muted">Connect a source first.</p> : (
        <table className="table">
          <thead><tr><th>Connection</th><th>Approve automatically when it matches</th><th /></tr></thead>
          <tbody>
            {conns.map((c) => (
              <tr key={c.name}>
                <td>{c.displayName}</td>
                <td><label className="check"><input type="checkbox" checked={local[c.name] ?? c.autoApprove} disabled={!canEdit} onChange={(e) => setAuto(c, e.target.checked)} /> {(local[c.name] ?? c.autoApprove) ? 'On' : 'Off'}</label></td>
                <td><Link to={`/discovery/connections/${c.name}`}>Trusted fields and schedule</Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="muted small">Health problems (a failed run, a source suddenly reporting far fewer items, a missed schedule, a collector offline) appear under <Link to="/findings">Findings</Link>.</p>
      {canEdit && !j.state.rulesDone && <p><button className="btn primary" disabled={busy} onClick={onDone}>These rules are right</button></p>}
    </div>
  )
}

function DoneStep({ j, canEdit, busy, onFinish }: { j: Journey; canEdit: boolean; busy: boolean; onFinish: () => void }) {
  const running = j.plan.filter((p) => p.status === 'running').length
  const failed = j.plan.filter((p) => p.status === 'failed')
  const open = j.steps.filter((s) => !s.done && s.key !== 'done')
  return (
    <div>
      <h2>{j.state.completedAt ? 'Discovery is set up' : 'Nearly there'}</h2>
      <ul>
        <li>{running} of {j.plan.length} source{j.plan.length === 1 ? '' : 's'} running{j.plan.some((p) => p.status === 'skipped') && `, ${j.plan.filter((p) => p.status === 'skipped').length} skipped for now`}.</li>
        {failed.map((f) => <li key={f.tool} className="bad-text">{f.label}: the last run failed. Open its connection to see why.</li>)}
        <li>{j.review.pending} item{j.review.pending === 1 ? '' : 's'} waiting for review, {j.review.approved} approved.</li>
      </ul>
      {open.length > 0 && <p className="note">Still open: {open.map((s) => s.title.toLowerCase()).join(', ')}. You can finish now and come back to them.</p>}
      <p><Link to="/discovery">Discovery</Link> · <Link to="/discovery/connections">Connections</Link> · <Link to="/findings">Findings</Link></p>
      {canEdit && !j.state.completedAt && <button className="btn primary" disabled={busy} onClick={onFinish}>Finish set-up</button>}
      {j.state.completedAt && <p className="muted small">You can come back to this page from Discovery at any time, for example to connect a skipped source.</p>}
    </div>
  )
}
