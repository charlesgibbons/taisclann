import { Link } from 'react-router-dom'
import { timeAgo } from '../context'
import { TypeBadge } from './ui'

// The application profile: patching, usage, departments, functions
// (business capabilities), interactions and sources. The same view serves an
// approved fact sheet and a discovered item still under review.

export interface ProfileRel {
  direction: 'out' | 'in'
  type: string
  label: string
  otherType: string
  otherId?: string
  otherName: string
  source: string
  pending: boolean
}

export interface Profile {
  summary: Record<string, any>
  patching: {
    lastPatched?: string
    version?: string
    daysSincePatch?: number
    oldestInfrastructurePatch?: string
    infrastructure: { id: string; type: string; name: string; os?: string; lastPatched?: string; relation: string }[]
  }
  usage: {
    activeUsers?: number; periodDays?: number; lastUsed?: string; history: { date: string; value: number }[]
    installed?: { devices: number; macs: number; total: number; versions?: string; macVersions?: string }
  }
  departments: { id?: string; name: string; users?: number; devices?: number; source: string; pending: boolean }[]
  owners: { id?: string; name: string; source: string; pending: boolean }[]
  functions: { id?: string; name: string; level?: string; source: string }[]
  interactions: ProfileRel[]
  sources: { recordId: string; source: string; sourceName?: string; status: string; firstSeen: string; lastSeen: string; missingSince?: string }[]
}

const fmtDate = (d?: string) => d ? new Date(d.length === 10 ? d + 'T00:00:00Z' : d).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : ''

function daysSince(d?: string): number | undefined {
  if (!d) return undefined
  const t = new Date(d.length === 10 ? d + 'T00:00:00Z' : d).getTime()
  return Number.isNaN(t) ? undefined : Math.floor((Date.now() - t) / 86400000)
}

// Patch age bands, shown as text and colour, never colour alone.
function PatchAge({ date }: { date?: string }) {
  const d = daysSince(date)
  if (d === undefined) return <span className="pill">No patch date</span>
  const [cls, label] = d <= 35 ? ['good', 'Current'] : d <= 90 ? ['warn', 'Due'] : ['bad', 'Overdue']
  return <span className={'status-pill ' + cls}>{label} · {d} days</span>
}

function Other({ r }: { r: { otherType: string; otherId?: string; otherName: string } }) {
  return r.otherId ? <Link to={`/fs/${r.otherType}/${r.otherId}`}>{r.otherName}</Link> : <span>{r.otherName}</span>
}

function Src({ s, pending }: { s: string; pending?: boolean }) {
  return <span className={'src-chip' + (s === 'manual' ? ' manual' : '')} title={pending ? 'The other end is still waiting for review' : undefined}>
    {s === 'manual' ? 'entered by a person' : s}{pending ? ' · awaiting review' : ''}
  </span>
}

// A one-series trend: 2px line, point markers with their values on hover,
// and the figures available as text.
function Trend({ points }: { points: { date: string; value: number }[] }) {
  if (points.length < 2) return null
  const w = 280, h = 64, pad = 6
  const max = Math.max(...points.map((p) => p.value), 1)
  const x = (i: number) => pad + (i * (w - 2 * pad)) / (points.length - 1)
  const y = (v: number) => h - pad - (v / max) * (h - 2 * pad)
  const d = points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p.value).toFixed(1)}`).join(' ')
  return (
    <figure className="trend">
      <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} role="img" aria-label={`Active users from ${fmtDate(points[0].date)} to ${fmtDate(points[points.length - 1].date)}`}>
        <line x1={pad} x2={w - pad} y1={h - pad} y2={h - pad} stroke="var(--line)" />
        <path d={d} fill="none" stroke="#338ced" strokeWidth={2} strokeLinejoin="round" />
        {points.map((p, i) => (
          <g key={p.date}>
            <circle cx={x(i)} cy={y(p.value)} r={10} fill="transparent"><title>{fmtDate(p.date)}: {p.value} active users</title></circle>
            <circle cx={x(i)} cy={y(p.value)} r={i === points.length - 1 ? 4 : 2.5} fill="#338ced" stroke="var(--panel)" strokeWidth={2} pointerEvents="none" />
          </g>
        ))}
      </svg>
      <details className="small"><summary>Figures</summary>
        <table className="table compact"><tbody>{points.map((p) => <tr key={p.date}><td>{fmtDate(p.date)}</td><td className="right">{p.value}</td></tr>)}</tbody></table>
      </details>
    </figure>
  )
}

export default function AppProfile({ p, underReview }: { p: Profile; underReview?: boolean }) {
  // Bars show active users (sign-ins) where any department has them, and
  // otherwise devices with the software installed.
  const byUsers = p.departments.some((d) => d.users !== undefined)
  const measure = (d: Profile['departments'][number]) => (byUsers ? d.users : d.devices)
  const measured = p.departments.filter((d) => measure(d) !== undefined)
  const maxBar = Math.max(1, ...measured.map((d) => measure(d) ?? 0))
  const inst = p.usage.installed
  const pt = p.patching
  return (
    <div className="profile-grid">
      <section className="card">
        <div className="card-head"><h2>Patching</h2></div>
        <dl className="facts">
          <dt>Last patched</dt><dd>{pt.lastPatched ? <>{fmtDate(pt.lastPatched)} <PatchAge date={pt.lastPatched} /></> : <span className="muted">Not known</span>}</dd>
          {pt.version && <><dt>Version</dt><dd>{pt.version}</dd></>}
          {pt.oldestInfrastructurePatch && <><dt>Oldest patch on its infrastructure</dt><dd>{fmtDate(pt.oldestInfrastructurePatch)} <PatchAge date={pt.oldestInfrastructurePatch} /></dd></>}
        </dl>
        {pt.infrastructure.length > 0 && (
          <table className="table compact">
            <thead><tr><th>Runs on</th><th>Operating system</th><th>Last patched</th></tr></thead>
            <tbody>
              {pt.infrastructure.map((s) => (
                <tr key={s.id}><td><TypeBadge type={s.type} small /> <Link to={`/fs/${s.type}/${s.id}`}>{s.name}</Link></td><td>{s.os ?? ''}</td>
                  <td>{s.lastPatched ? fmtDate(s.lastPatched) : <span className="muted">unknown</span>}</td></tr>
              ))}
            </tbody>
          </table>
        )}
        {!pt.lastPatched && pt.infrastructure.length === 0 && <p className="muted small">Patch dates come from endpoint management or vulnerability tools, a spreadsheet, or the infrastructure the application runs on.</p>}
      </section>

      <section className="card">
        <div className="card-head"><h2>Usage</h2></div>
        {p.usage.activeUsers != null ? (
          <div className="usage-head">
            <div><span className="big-num">{p.usage.activeUsers}</span> active users{p.usage.periodDays ? ` in the last ${p.usage.periodDays} days` : ''}</div>
            {p.usage.lastUsed && <div className="muted small">Last used {fmtDate(p.usage.lastUsed)}</div>}
          </div>
        ) : !inst && <p className="muted">No usage reported yet. Single sign-on logs (Entra ID, Okta) give active users and last use; device management (Intune, Jamf) gives installs.</p>}
        <Trend points={p.usage.history} />
        {inst && (
          <dl className="facts">
            <dt>Installed on</dt>
            <dd>{inst.total} device{inst.total === 1 ? '' : 's'}{inst.devices > 0 && inst.macs > 0 && <span className="muted"> ({inst.devices} managed by Intune, {inst.macs} Macs)</span>}</dd>
            {inst.versions && <><dt>Versions{inst.macVersions ? ' (Intune)' : ''}</dt><dd>{inst.versions}</dd></>}
            {inst.macVersions && <><dt>Versions{inst.versions ? ' (Macs)' : ''}</dt><dd>{inst.macVersions}</dd></>}
          </dl>
        )}
      </section>

      <section className="card">
        <div className="card-head"><h2>Departments</h2></div>
        {p.departments.length === 0 && p.owners.length === 0 && <p className="muted">No departments linked{underReview ? ' by this source. You can set an owner when you approve.' : ' yet.'}</p>}
        {p.owners.length > 0 && <p><strong>Owned by</strong> {p.owners.map((o, i) => <span key={i}>{i > 0 && ', '}<Other r={{ otherType: 'organisation', otherId: o.id, otherName: o.name }} /></span>)}</p>}
        {measured.length > 0 && (
          <div className="bars" aria-label={byUsers ? 'Active users by department' : 'Devices with it installed, by department'}>
            {measured.map((d) => (
              <div key={d.name} className="bar-row">
                <span className="bar-label"><Other r={{ otherType: 'organisation', otherId: d.id, otherName: d.name }} />{d.pending && <span className="muted small"> (awaiting review)</span>}</span>
                <span className="bar-track"><span className="bar-fill" style={{ width: `${((measure(d) ?? 0) / maxBar) * 100}%` }} /></span>
                <span className="bar-val">{byUsers ? `${d.users} users` : `${d.devices} devices`}</span>
              </div>
            ))}
          </div>
        )}
        {p.departments.some((d) => measure(d) === undefined) && (
          <p><strong>Used by</strong> {p.departments.filter((d) => measure(d) === undefined).map((d, i) => <span key={d.name}>{i > 0 && ', '}<Other r={{ otherType: 'organisation', otherId: d.id, otherName: d.name }} />{d.pending && <span className="muted small"> (awaiting review)</span>}</span>)}</p>
        )}
      </section>

      <section className="card">
        <div className="card-head"><h2>Functions</h2></div>
        {p.functions.length === 0
          ? <p className="muted">No business capabilities linked{underReview ? '. Choose them when you approve.' : '. Add a “supports” relation to a business capability.'}</p>
          : <div className="chip-row">{p.functions.map((f, i) => <span key={i} className="chip">{f.level && <strong>{f.level} </strong>}<Other r={{ otherType: 'business_capability', otherId: f.id, otherName: f.name }} /></span>)}</div>}
      </section>

      <section className="card span2">
        <div className="card-head"><h2>Interactions</h2></div>
        {p.interactions.length === 0 ? <p className="muted">No interfaces or dependencies recorded.</p> : (
          <table className="table compact">
            <thead><tr><th>Relation</th><th>With</th><th>Source</th></tr></thead>
            <tbody>
              {p.interactions.map((r, i) => (
                <tr key={i}><td>{r.direction === 'out' ? '→' : '←'} {r.label}</td><td><TypeBadge type={r.otherType} small /> <Other r={r} /></td><td><Src s={r.source} pending={r.pending} /></td></tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="card span2">
        <div className="card-head"><h2>Sources</h2></div>
        {p.sources.length === 0 ? <p className="muted">Not reported by any discovery source: entered by hand.</p> : (
          <table className="table compact">
            <thead><tr><th>Source</th><th>Status</th><th>First seen</th><th>Last seen</th></tr></thead>
            <tbody>
              {p.sources.map((s) => (
                <tr key={s.recordId}>
                  <td><Link to={`/discovery/connections/${s.source}`}>{s.sourceName || s.source}</Link></td>
                  <td>{s.status}{s.missingSince && <strong className="missing"> · no longer seen since {timeAgo(s.missingSince)}</strong>}</td>
                  <td className="muted">{timeAgo(s.firstSeen)}</td><td className="muted">{timeAgo(s.lastSeen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  )
}
