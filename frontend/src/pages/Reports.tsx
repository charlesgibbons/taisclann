import { Fragment, useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { get } from '../api'
import { useApp } from '../context'
import { Empty, ErrorNote, TypeBadge } from '../components/ui'

// Lifecycle phase colours: an ordered blue ramp for Plan → Active, then amber
// and red for the risk phases. Validated with the dataviz palette checker
// (CVD and normal-vision separation pass); every use carries a text label.
export const PHASES = ['Plan', 'Phase in', 'Active', 'Phase out', 'End of life'] as const
export const PHASE_COLOUR: Record<string, string> = {
  Plan: '#84b9f3',
  'Phase in': '#338ced',
  Active: '#1757ac',
  'Phase out': '#f2a600',
  'End of life': '#ec4647',
  'Not set': '#c9ced8',
}
const BLUE = ['#eef4fd', '#cce3fd', '#9dc8f7', '#6aabf1', '#338ced', '#2370cd', '#1757ac', '#0e3d7e']
const ORANGE = ['#fff3ea', '#fde0cc', '#fbb98f', '#f68f52', '#e76624', '#b84a12']

function ramp(steps: string[], v: number) {
  if (v <= 0) return steps[0]
  return steps[Math.min(steps.length - 1, 1 + Math.floor(v * (steps.length - 1)))]
}
function inkOn(bg: string) {
  const n = parseInt(bg.slice(1), 16)
  const l = (0.299 * (n >> 16) + 0.587 * ((n >> 8) & 255) + 0.114 * (n & 255)) / 255
  return l < 0.55 ? '#ffffff' : '#1d2433'
}

function PhaseLegend({ phases = [...PHASES] }: { phases?: string[] }) {
  return (
    <div className="legend">
      {phases.map((p) => (
        <span key={p}><i style={{ background: PHASE_COLOUR[p] }} />{p}</span>
      ))}
    </div>
  )
}

// ---------------- capability map ----------------

interface AppRef { id: string; name: string; criticality?: string; phase?: string }
interface Cap { id: string; name: string; level: number; apps: AppRef[]; appCount: number; risky: number; phases: Record<string, number>; children: Cap[] }

function CapabilityMap() {
  const [caps, setCaps] = useState<Cap[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [metric, setMetric] = useState<'count' | 'risk' | 'none'>('count')
  const [showApps, setShowApps] = useState(true)
  useEffect(() => { get<Cap[]>('/api/reports/capabilities').then(setCaps).catch((e) => setError(e.message)) }, [])

  const max = useMemo(() => {
    let m = 1
    const walk = (c: Cap) => { m = Math.max(m, c.appCount); c.children.forEach(walk) }
    caps?.forEach(walk)
    return m
  }, [caps])

  const colour = (c: Cap) => {
    if (metric === 'none') return '#ffffff'
    if (metric === 'count') return ramp(BLUE, c.appCount / max)
    return c.appCount === 0 ? '#f4f6fa' : ramp(ORANGE, c.risky / c.appCount)
  }
  const tip = (c: Cap) =>
    `${c.name}\n${c.appCount} application${c.appCount === 1 ? '' : 's'}` +
    (c.appCount ? `\n${Object.entries(c.phases).map(([p, n]) => `${p}: ${n}`).join('\n')}` : '')

  function Box({ c }: { c: Cap }) {
    const bg = colour(c)
    const ink = inkOn(bg)
    return (
      <div className={'cap cap-l' + Math.min(c.level, 3)} style={{ background: bg, color: ink }} title={tip(c)}>
        <div className="cap-head">
          <Link to={`/fs/business_capability/${c.id}`} style={{ color: ink }}>{c.name}</Link>
          <span className="cap-num">{metric === 'risk' && c.appCount ? `${Math.round((c.risky / c.appCount) * 100)}%` : c.appCount}</span>
        </div>
        {showApps && c.apps.length > 0 && (
          <div className="cap-apps">
            {c.apps.map((a) => (
              <Link key={a.id} to={`/fs/application/${a.id}`} className="cap-app" title={`${a.name}\n${a.criticality ?? ''}\n${a.phase ?? 'Lifecycle not set'}`}>
                <i style={{ background: PHASE_COLOUR[a.phase || 'Not set'] }} />{a.name}
              </Link>
            ))}
          </div>
        )}
        {c.children.length > 0 && <div className="cap-children">{c.children.map((ch) => <Box key={ch.id} c={ch} />)}</div>}
      </div>
    )
  }

  if (error) return <ErrorNote error={error} />
  if (!caps) return <p className="muted">Loading…</p>
  if (caps.length === 0) return <Empty title="No business capabilities yet"><p>Add capabilities, nest them with “is part of”, and link applications with “supports”.</p></Empty>
  return (
    <>
      <div className="filters">
        <label className="inline">Colour by
          <select value={metric} onChange={(e) => setMetric(e.target.value as any)}>
            <option value="count">Number of applications</option>
            <option value="risk">Lifecycle risk (share in phase out or end of life)</option>
            <option value="none">No colour</option>
          </select>
        </label>
        <label className="check"><input type="checkbox" checked={showApps} onChange={(e) => setShowApps(e.target.checked)} /> Show applications</label>
        {metric !== 'none' && (
          <div className="legend ramp-legend">
            <span className="muted small">{metric === 'count' ? 'Fewer' : '0%'}</span>
            {(metric === 'count' ? BLUE : ORANGE).slice(1).map((c) => <i key={c} style={{ background: c }} />)}
            <span className="muted small">{metric === 'count' ? `${max} applications` : '100%'}</span>
          </div>
        )}
      </div>
      {showApps && <PhaseLegend phases={[...PHASES, 'Not set']} />}
      <div className="cap-map">{caps.map((c) => <Box key={c.id} c={c} />)}</div>
      <p className="muted small">Counts include applications supporting a capability's children. Hover a box for the lifecycle breakdown.</p>
    </>
  )
}

// ---------------- application × organisation ----------------

interface Matrix {
  orgs: { id: string; name: string; kind?: string; parentId?: string; depth: number }[]
  apps: AppRef[]
  cells: { appId: string; orgId: string; uses: boolean; owns: boolean; inherited: boolean }[]
}

function AppOrgMatrix() {
  const { typeOf } = useApp()
  const [kind, setKind] = useState('')
  const [rollup, setRollup] = useState(true)
  const [crit, setCrit] = useState('')
  const [gapsOnly, setGapsOnly] = useState(false)
  const [m, setM] = useState<Matrix | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    const p = new URLSearchParams({ rollup: String(rollup) })
    if (kind) p.set('kind', kind)
    get<Matrix>(`/api/reports/app-org?${p}`).then(setM).catch((e) => setError(e.message))
  }, [kind, rollup])

  const kinds = typeOf('organisation')?.fields.find((f) => f.key === 'kind')?.options ?? []
  const cellMap = useMemo(() => new Map((m?.cells ?? []).map((c) => [c.appId + '|' + c.orgId, c])), [m])
  const directCount = (appId: string) => (m?.cells ?? []).filter((c) => c.appId === appId && !c.inherited).length

  if (error) return <ErrorNote error={error} />
  if (!m) return <p className="muted">Loading…</p>
  const apps = m.apps.filter((a) => (!crit || a.criticality?.startsWith(crit)) && (!gapsOnly || directCount(a.id) === 0))
  return (
    <>
      <div className="filters">
        <label className="inline">Organisations
          <select value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">All kinds</option>
            {kinds.map((k) => <option key={k}>{k}</option>)}
          </select>
        </label>
        <label className="inline">Applications
          <select value={crit} onChange={(e) => setCrit(e.target.value)}>
            <option value="">All</option>
            <option value="C1">C1 only</option>
            <option value="C2">C2 only</option>
          </select>
        </label>
        <label className="check"><input type="checkbox" checked={rollup} onChange={(e) => setRollup(e.target.checked)} /> Roll usage up to parent organisations</label>
        <label className="check"><input type="checkbox" checked={gapsOnly} onChange={(e) => setGapsOnly(e.target.checked)} /> Only applications with no organisation</label>
      </div>
      <div className="legend">
        <span><b className="mx mx-u">U</b>Uses</span>
        <span><b className="mx mx-o">O</b>Owns</span>
        <span><b className="mx mx-u inh">U</b>Through a child organisation</span>
      </div>
      {m.orgs.length === 0 ? <Empty title="No organisations yet" /> : (
        <div className="table-wrap">
          <table className="table matrix-grid">
            <thead>
              <tr>
                <th className="sticky-col">Application</th>
                {m.orgs.map((o) => (
                  <th key={o.id} className="org-col" title={o.kind}>
                    <Link to={`/fs/organisation/${o.id}`}>{'· '.repeat(o.depth)}{o.name}</Link>
                    {o.kind && <small>{o.kind}</small>}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {apps.map((a) => (
                <tr key={a.id}>
                  <td className="sticky-col">
                    <Link to={`/fs/application/${a.id}`}>{a.name}</Link>
                    {a.criticality && <span className="muted small"> · {a.criticality.slice(0, 2)}</span>}
                    {directCount(a.id) === 0 && <span className="sev sev-low" style={{ marginLeft: 6 }}>no organisation</span>}
                  </td>
                  {m.orgs.map((o) => {
                    const c = cellMap.get(a.id + '|' + o.id)
                    return (
                      <td key={o.id} className="center mx-cell" title={c ? `${a.name} — ${o.name}: ${[c.uses && 'uses', c.owns && 'owns'].filter(Boolean).join(' and ')}${c.inherited ? ' (through a child organisation)' : ''}` : ''}>
                        {c?.uses && <b className={'mx mx-u' + (c.inherited ? ' inh' : '')}>U</b>}
                        {c?.owns && <b className={'mx mx-o' + (c.inherited ? ' inh' : '')}>O</b>}
                      </td>
                    )
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted small">Record usage with the “is used by” and “is owned by” relations from an application to an organisation.</p>
    </>
  )
}

// ---------------- lifecycle roadmap ----------------

interface Roadmap {
  from: string; to: string; today: string; undated: number
  items: { type: string; id: string; name: string; criticality?: string; current?: string; segments: { phase: string; start: string; end: string }[] }[]
}

const LIFECYCLE_TYPES = ['application', 'saas', 'database', 'server', 'network_device']
const day = (s: string) => new Date(s + 'T00:00:00Z').getTime()

function useWindow() {
  const y = new Date().getUTCFullYear()
  const [from, setFrom] = useState(`${y - 1}-01-01`)
  const [to, setTo] = useState(`${y + 3}-12-31`)
  const presets: [string, string, string][] = [
    ['Last year to +3 years', `${y - 1}-01-01`, `${y + 3}-12-31`],
    ['This year to +5 years', `${y}-01-01`, `${y + 5}-12-31`],
    ['Last 5 years to +5', `${y - 5}-01-01`, `${y + 5}-12-31`],
  ]
  const controls = (
    <>
      <label className="inline">Period
        <select value={`${from}|${to}`} onChange={(e) => { const [f, t] = e.target.value.split('|'); setFrom(f); setTo(t) }}>
          {presets.map(([l, f, t]) => <option key={l} value={`${f}|${t}`}>{l}</option>)}
          {!presets.some(([, f, t]) => f === from && t === to) && <option value={`${from}|${to}`}>Custom</option>}
        </select>
      </label>
      <label className="inline">From<input type="date" value={from} onChange={(e) => e.target.value && setFrom(e.target.value)} /></label>
      <label className="inline">To<input type="date" value={to} onChange={(e) => e.target.value && setTo(e.target.value)} /></label>
    </>
  )
  return { from, to, controls }
}

function Axis({ from, to }: { from: string; to: string }) {
  const a = day(from), b = day(to)
  const ticks: { label: string; x: number; year: boolean }[] = []
  const start = new Date(from + 'T00:00:00Z')
  for (let d = new Date(Date.UTC(start.getUTCFullYear(), Math.floor(start.getUTCMonth() / 3) * 3, 1)); d.getTime() <= b; d.setUTCMonth(d.getUTCMonth() + 3)) {
    if (d.getTime() < a) continue
    const q = d.getUTCMonth() / 3 + 1
    ticks.push({ label: q === 1 ? String(d.getUTCFullYear()) : `Q${q}`, x: ((d.getTime() - a) / (b - a)) * 100, year: q === 1 })
  }
  return (
    <div className="rm-axis">
      {ticks.map((t, i) => <span key={i} className={t.year ? 'year' : ''} style={{ left: `${t.x}%` }}>{t.label}</span>)}
    </div>
  )
}

function LifecycleRoadmap() {
  const { typeOf } = useApp()
  const { from, to, controls } = useWindow()
  const [types, setTypes] = useState<string[]>(['application'])
  const [rm, setRm] = useState<Roadmap | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    if (types.length === 0) return
    get<Roadmap>(`/api/reports/roadmap?types=${types.join(',')}&from=${from}&to=${to}`).then((r) => { setRm(r); setError(null) }).catch((e) => setError(e.message))
  }, [types, from, to])

  const a = day(from), b = day(to)
  const pct = (s: string) => ((day(s) - a) / (b - a)) * 100
  const fmt = (s: string) => new Date(s + 'T00:00:00Z').toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
  let lastType = ''
  return (
    <>
      <div className="filters">
        <div className="chip-row tight">
          {LIFECYCLE_TYPES.map((t) => (
            <button key={t} className={'chip' + (types.includes(t) ? ' on' : '')}
              onClick={() => setTypes(types.includes(t) ? types.filter((x) => x !== t) : [...types, t])}>
              {typeOf(t)?.plural ?? t}
            </button>
          ))}
        </div>
        {controls}
      </div>
      <PhaseLegend />
      <ErrorNote error={error} />
      {rm && (rm.items.length === 0 ? (
        <Empty title="Nothing with lifecycle dates in this period">
          <p>Add dates in the Lifecycle fields of a fact sheet (Plan from, Phase in from, Active from, Phase out from, End of life from).</p>
        </Empty>
      ) : (
        <div className="card roadmap">
          <div className="rm-row rm-head"><div className="rm-name" /><div className="rm-track"><Axis from={from} to={to} /></div></div>
          {rm.items.map((it) => {
            const header = types.length > 1 && it.type !== lastType
            lastType = it.type
            return (
              <Fragment key={it.type + it.id}>
                {header && <div className="rm-group"><TypeBadge type={it.type} small /></div>}
                <div className="rm-row">
                  <div className="rm-name">
                    <Link to={`/fs/${it.type}/${it.id}`}>{it.name}</Link>
                    {it.criticality && <span className="muted small"> · {it.criticality.slice(0, 2)}</span>}
                  </div>
                  <div className="rm-track">
                    {it.segments.map((sg, i) => (
                      <div key={i} className="rm-seg" title={`${it.name}\n${sg.phase}: ${fmt(sg.start)} – ${sg.end === rm.to ? 'onwards' : fmt(sg.end)}`}
                        style={{ left: `${pct(sg.start)}%`, width: `calc(${pct(sg.end) - pct(sg.start)}% - 2px)`, background: PHASE_COLOUR[sg.phase] }}>
                        {pct(sg.end) - pct(sg.start) > 9 && <span style={{ color: inkOn(PHASE_COLOUR[sg.phase]) }}>{sg.phase}</span>}
                      </div>
                    ))}
                    {rm.today >= from && rm.today <= to && <div className="rm-today" style={{ left: `${pct(rm.today)}%` }} />}
                  </div>
                </div>
              </Fragment>
            )
          })}
          <p className="muted small rm-foot">
            The red line marks today. {rm.undated > 0 && `${rm.undated} fact sheet${rm.undated === 1 ? ' has' : 's have'} no lifecycle dates and ${rm.undated === 1 ? 'is' : 'are'} not shown.`}
          </p>
        </div>
      ))}
    </>
  )
}

// ---------------- technology risk ----------------

interface TechRisk {
  periods: { date: string; label: string; byPhase: Record<string, number>; undated: number; appsAtRisk: Record<string, number>; atRisk: number }[]
  risks: { appId: string; appName: string; criticality?: string; techType: string; techId: string; techName: string; endOfLife: string }[]
}

function StackedBars({ periods, keys, colours, valueOf, title, todayDate }: {
  periods: TechRisk['periods']; keys: string[]; colours: Record<string, string>
  valueOf: (p: TechRisk['periods'][number], k: string) => number; title: string; todayDate: string
}) {
  const [hover, setHover] = useState<number | null>(null)
  const W = 960, H = 240, L = 36, B = 26, T = 10
  const totals = periods.map((p) => keys.reduce((s, k) => s + valueOf(p, k), 0))
  const max = Math.max(1, ...totals)
  const nice = max <= 5 ? max : Math.ceil(max / 5) * 5
  const step = (W - L) / periods.length
  const bw = Math.max(6, step - 6)
  const y = (v: number) => H - B - ((H - B - T) * v) / nice
  const ticks = Array.from(new Set([0, Math.round(nice / 2), nice]))
  const todayIdx = periods.findIndex((p, i) => p.date <= todayDate && (i === periods.length - 1 || periods[i + 1].date > todayDate))
  return (
    <div className="chart">
      <h3 className="chart-title">{title}</h3>
      <div className="chart-box">
        <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={title} onMouseLeave={() => setHover(null)}>
          {ticks.map((t) => (
            <g key={t}>
              <line x1={L} x2={W} y1={y(t)} y2={y(t)} stroke="#e3e7ef" />
              <text x={L - 6} y={y(t) + 4} textAnchor="end" fontSize="11" fill="#66708a">{t}</text>
            </g>
          ))}
          {periods.map((p, i) => {
            let acc = 0
            const x = L + i * step + (step - bw) / 2
            return (
              <g key={p.date}>
                <rect x={L + i * step} y={T} width={step} height={H - B - T} fill={hover === i ? '#f2f5fb' : 'transparent'} onMouseEnter={() => setHover(i)} />
                {keys.map((k) => {
                  const v = valueOf(p, k)
                  if (!v) return null
                  const y0 = y(acc), y1 = y(acc + v)
                  acc += v
                  return <rect key={k} x={x} y={y1} width={bw} height={Math.max(0, y0 - y1 - 2)} fill={colours[k]} rx={acc === totals[i] ? 3 : 0} pointerEvents="none" />
                })}
                {(i % Math.ceil(periods.length / 12) === 0) && <text x={x + bw / 2} y={H - 8} textAnchor="middle" fontSize="11" fill="#66708a">{p.label}</text>}
              </g>
            )
          })}
          {todayIdx >= 0 && <line x1={L + todayIdx * step + step / 2} x2={L + todayIdx * step + step / 2} y1={T} y2={H - B} stroke="#d1495b" strokeDasharray="3 3" />}
        </svg>
        {hover !== null && (
          <div className="chart-tip" style={{ left: `${((L + hover * step + step / 2) / W) * 100}%` }}>
            <strong>{periods[hover].label}</strong>
            {keys.map((k) => valueOf(periods[hover], k) > 0 && (
              <div key={k}><i style={{ background: colours[k] }} />{k}: {valueOf(periods[hover], k)}</div>
            ))}
            {totals[hover] === 0 && <div className="muted">None</div>}
          </div>
        )}
      </div>
    </div>
  )
}

function TechnologyRisk() {
  const { typeOf } = useApp()
  const { from, to, controls } = useWindow()
  const [tr, setTr] = useState<TechRisk | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [table, setTable] = useState(false)
  useEffect(() => {
    get<TechRisk>(`/api/reports/tech-risk?from=${from}&to=${to}`).then((r) => { setTr(r); setError(null) }).catch((e) => setError(e.message))
  }, [from, to])
  const today = new Date().toISOString().slice(0, 10)
  const critKeys = ['C1 Business critical', 'C2 Important', 'C3 Supporting', 'C4 Non-essential', 'Not set']
  const critColours: Record<string, string> = { 'C1 Business critical': '#ec4647', 'C2 Important': '#f47230', 'C3 Supporting': '#f2a600', 'C4 Non-essential': '#84b9f3', 'Not set': '#c9ced8' }
  const fmt = (s: string) => new Date(s + 'T00:00:00Z').toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })

  return (
    <>
      <div className="filters">{controls}<label className="check"><input type="checkbox" checked={table} onChange={(e) => setTable(e.target.checked)} /> Show as table</label></div>
      <ErrorNote error={error} />
      {tr && (
        <>
          <p className="muted">
            Servers, databases and network devices by lifecycle phase at the start of each quarter. End of life comes from “End of life from”,
            or from the support end date where that is missing. An application is at risk when anything it runs on, is hosted in, reads from,
            writes to, depends on or connects through (up to three steps away) is at end of life.
          </p>
          {table ? (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Quarter</th>{PHASES.map((p) => <th key={p}>{p}</th>)}<th>No dates</th><th>Applications at risk</th></tr></thead>
                <tbody>
                  {tr.periods.map((p) => (
                    <tr key={p.date}><td>{p.label}</td>{PHASES.map((ph) => <td key={ph}>{p.byPhase[ph] ?? 0}</td>)}<td className="muted">{p.undated}</td><td><strong>{p.atRisk}</strong></td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <>
              <section className="card">
                <PhaseLegend />
                <StackedBars periods={tr.periods} keys={[...PHASES]} colours={PHASE_COLOUR} valueOf={(p, k) => p.byPhase[k] ?? 0} title="Technology by lifecycle phase" todayDate={today} />
              </section>
              <section className="card">
                <div className="legend">{critKeys.map((k) => <span key={k}><i style={{ background: critColours[k] }} />{k}</span>)}</div>
                <StackedBars periods={tr.periods} keys={critKeys} colours={critColours} valueOf={(p, k) => p.appsAtRisk[k] ?? 0} title="Applications depending on end-of-life technology" todayDate={today} />
              </section>
            </>
          )}
          <h2>Applications and their earliest end-of-life dependency</h2>
          {tr.risks.length === 0 ? <p className="muted">No application depends on technology reaching end of life in this period.</p> : (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>End of life</th><th>Application</th><th>Criticality</th><th>Depends on</th><th></th></tr></thead>
                <tbody>
                  {tr.risks.map((r) => (
                    <tr key={r.appId}>
                      <td className="nowrap">{fmt(r.endOfLife)}</td>
                      <td><Link to={`/fs/application/${r.appId}`}>{r.appName}</Link></td>
                      <td>{r.criticality ?? '—'}</td>
                      <td><Link to={`/fs/${r.techType}/${r.techId}`} className="fs-link"><TypeBadge type={r.techType} small /> {r.techName}</Link></td>
                      <td>{r.endOfLife <= today ? <span className="sev sev-high">already end of life</span> : <span className="sev sev-medium">upcoming</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="muted small">{typeOf('server')?.plural}, {typeOf('database')?.plural?.toLowerCase()} and {typeOf('network_device')?.plural?.toLowerCase()} without lifecycle dates are counted as “No dates” and cannot raise risk.</p>
        </>
      )}
    </>
  )
}

// ---------------- page ----------------

const TABS = [
  ['capabilities', 'Business capability map'],
  ['matrix', 'Application × organisation'],
  ['roadmap', 'Lifecycle roadmap'],
  ['risk', 'Technology risk'],
] as const

export default function Reports() {
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') ?? 'capabilities'
  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Reports</h1>
          <p className="muted">How applications support the business, who uses them, and where lifecycles create risk.</p>
        </div>
      </div>
      <div className="tabs">
        {TABS.map(([k, l]) => <button key={k} className={tab === k ? 'on' : ''} onClick={() => setParams({ tab: k })}>{l}</button>)}
      </div>
      {tab === 'capabilities' && <CapabilityMap />}
      {tab === 'matrix' && <AppOrgMatrix />}
      {tab === 'roadmap' && <LifecycleRoadmap />}
      {tab === 'risk' && <TechnologyRisk />}
    </div>
  )
}
