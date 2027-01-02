import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { del, get, post, put, type Doc, type GraphData, type Relation } from '../api'
import { completeness, display, timeAgo, useApp } from '../context'
import GraphView from '../components/GraphView'
import { PHASES, PHASE_COLOUR } from './Reports'
import { Completeness, ErrorNote, FactSheetLink, FieldGrid, Modal, TypeBadge, compact } from '../components/ui'
import AppProfile, { type Profile } from '../components/AppProfile'
import SourcesPanel from '../components/SourcesPanel'
import IntentPanel from '../components/IntentPanel'

const PROFILE_TYPES = ['application', 'saas']

function ProvBadge({ p }: { p?: { kind: string; source?: string; at: string } }) {
  if (!p || p.kind === 'manual') return null
  const when = new Date(p.at).toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })
  if (p.kind === 'pack') return <span className="prov prov-pack" title={`Added by the starter pack “${p.source}” on ${when}`}>demo</span>
  return p.kind === 'discovered'
    ? <span className="prov prov-disc" title={`Set by discovery source “${p.source}” on ${when}`}>{p.source}</span>
    : <span className="prov prov-import" title={`Set by bulk import on ${when}`}>import</span>
}

const LC_FIELDS = ['lifecyclePlan', 'lifecyclePhaseIn', 'lifecycleActive', 'lifecyclePhaseOut', 'lifecycleEndOfLife']

// A compact LeanIX-style lifecycle strip: each dated phase with its start.
function LifecycleStrip({ data }: { data: Record<string, any> }) {
  const phases = PHASES.map((p, i) => ({ phase: p, date: data[LC_FIELDS[i]] || (i === 4 ? data.supportEnd : '') }))
    .filter((p) => /^\d{4}-\d{2}-\d{2}$/.test(p.date ?? ''))
    .sort((a, b) => a.date.localeCompare(b.date))
  if (phases.length === 0) return null
  const today = new Date().toISOString().slice(0, 10)
  const fmt = (s: string) => new Date(s + 'T00:00:00Z').toLocaleDateString('en-GB', { month: 'short', year: 'numeric' })
  return (
    <div className="lc-strip" aria-label="Lifecycle">
      {phases.map((p, i) => {
        const current = p.date <= today && (i === phases.length - 1 || phases[i + 1].date > today)
        return (
          <div key={p.phase} className={'lc-step' + (current ? ' now' : '') + (p.date > today ? ' future' : '')}>
            <i style={{ background: PHASE_COLOUR[p.phase] }} />
            <strong>{p.phase}</strong>
            <span>{fmt(p.date)}</span>
            {current && <em>now</em>}
          </div>
        )
      })}
    </div>
  )
}

function AddRelation({ type, id, onClose, onAdded }: { type: string; id: string; onClose: () => void; onAdded: () => void }) {
  const { relationTypes, types } = useApp()
  const [rel, setRel] = useState(relationTypes[0]?.key ?? 'depends_on')
  const [dir, setDir] = useState<'out' | 'in'>('out')
  const [otherType, setOtherType] = useState('')
  const [q, setQ] = useState('')
  const [hits, setHits] = useState<{ type: string; id: string; name: string }[]>([])
  const [target, setTarget] = useState<{ type: string; id: string; name: string } | null>(null)
  const [description, setDescription] = useState('')
  const [group, setGroup] = useState('')
  const [error, setError] = useState<string | null>(null)
  // Relations that say what a record needs can be redundant (intent graph).
  const needsKinds = ['runs_on', 'hosted_in', 'depends_on', 'connects_through', 'authenticates_via', 'licensed_by', 'supported_by', 'reads_from']

  useEffect(() => {
    if (q.trim().length < 2) {
      setHits([])
      return
    }
    const t = setTimeout(() => {
      const p = new URLSearchParams({ q })
      if (otherType) p.set('type', otherType)
      get<typeof hits>(`/api/search?${p}`).then((h) => setHits(h.filter((x) => !(x.type === type && x.id === id)))).catch(() => {})
    }, 200)
    return () => clearTimeout(t)
  }, [q, otherType, type, id])

  async function save() {
    if (!target) return
    const body =
      dir === 'out'
        ? { fromType: type, from: id, toType: target.type, to: target.id, type: rel, description, redundancyGroup: needsKinds.includes(rel) ? group : '' }
        : { fromType: target.type, from: target.id, toType: type, to: id, type: rel, description, redundancyGroup: needsKinds.includes(rel) ? group : '' }
    try {
      await post('/api/relations', body)
      onAdded()
    } catch (e: any) {
      setError(e.message)
    }
  }

  return (
    <Modal title="Add relation" onClose={onClose}>
      <ErrorNote error={error} />
      <div className="form-col">
        <label>
          Relationship
          <div className="row">
            <select value={dir} onChange={(e) => setDir(e.target.value as 'out' | 'in')} aria-label="Direction">
              <option value="out">This fact sheet</option>
              <option value="in">The other fact sheet</option>
            </select>
            <select value={rel} onChange={(e) => setRel(e.target.value)} aria-label="Relation type">
              {relationTypes.map((r) => <option key={r.key} value={r.key}>{r.label}</option>)}
            </select>
            <span className="muted">{dir === 'out' ? 'the other' : 'this one'}</span>
          </div>
        </label>
        <label>
          Find the other fact sheet
          <div className="row">
            <select value={otherType} onChange={(e) => setOtherType(e.target.value)} aria-label="Type">
              <option value="">Any type</option>
              {types.map((t) => <option key={t.key} value={t.key}>{t.label}</option>)}
            </select>
            <input className="grow" value={q} onChange={(e) => { setQ(e.target.value); setTarget(null) }} placeholder="Type at least two letters" autoFocus />
          </div>
        </label>
        {!target && hits.length > 0 && (
          <div className="pick-list">
            {hits.map((h) => (
              <button key={h.type + h.id} onClick={() => setTarget(h)}><TypeBadge type={h.type} small /> {h.name}</button>
            ))}
          </div>
        )}
        {target && <div className="note">Selected: <TypeBadge type={target.type} small /> {target.name}</div>}
        <label>
          Description (optional)
          <input value={description} onChange={(e) => setDescription(e.target.value)} placeholder="e.g. nightly SFTP of payroll file" />
        </label>
        {needsKinds.includes(rel) && (
          <label>
            Redundancy group (optional)
            <input value={group} maxLength={60} onChange={(e) => setGroup(e.target.value)} placeholder="e.g. web" />
            <span className="muted small">Give the same name to each of several it can run on or depend on: then it needs only one of them, and losing one puts it at risk rather than stopping it.</span>
          </label>
        )}
      </div>
      <div className="modal-foot">
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={!target} onClick={save}>Add relation</button>
      </div>
    </Modal>
  )
}

export default function FactSheet() {
  const { type: typeKey = '', id = '' } = useParams()
  const { typeOf, can, relationLabel, relationTypes } = useApp()
  const type = typeOf(typeKey)
  const nav = useNavigate()
  const [doc, setDoc] = useState<Doc | null>(null)
  const [relations, setRelations] = useState<Relation[]>([])
  const [tab, setTab] = useState<'overview' | 'profile' | 'impact' | 'relations' | 'sources' | 'graph' | 'attributes' | 'history'>('overview')
  const [profile, setProfile] = useState<Profile | null>(null)
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState<Record<string, any>>({})
  const [raw, setRaw] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)
  const [graph, setGraph] = useState<GraphData | null>(null)
  const [depth, setDepth] = useState(2)
  const [history, setHistory] = useState<any[]>([])
  const [prov, setProv] = useState<Record<string, { kind: string; source?: string; by?: string; at: string }>>({})
  const [links, setLinks] = useState<{ id: string; source: string; key: string; lastSeen: string; missingSince?: string }[]>([])

  const load = useCallback(async () => {
    try {
      const r = await get<{ doc: Doc; relations: Relation[]; provenance?: typeof prov; discovery?: typeof links }>(`/api/fs/${typeKey}/${id}`)
      setDoc(r.doc)
      setProv(r.provenance ?? {})
      setLinks(r.discovery ?? [])
      setRelations(r.relations)
      setDraft(r.doc.data)
      setRaw(JSON.stringify(r.doc.data, null, 2))
      setError(null)
    } catch (e: any) {
      setError(e.message)
    }
  }, [typeKey, id])

  useEffect(() => {
    setTab('overview')
    setEditing(false)
    void load()
  }, [load])

  useEffect(() => {
    if (tab === 'graph') get<GraphData>(`/api/graph?root=${typeKey}/${id}&depth=${depth}`).then(setGraph).catch((e) => setError(e.message))
    if (tab === 'history') get<any[]>(`/api/fs/${typeKey}/${id}/history`).then(setHistory).catch(() => {})
    if (tab === 'profile') get<Profile>(`/api/fs/${typeKey}/${id}/profile`).then(setProfile).catch((e) => setError(e.message))
  }, [tab, typeKey, id, depth, relations])

  async function save(data: Record<string, any>) {
    if (!doc) return
    try {
      const d = await put<Doc>(`/api/fs/${typeKey}/${id}`, { data: compact(data), version: doc.version })
      setDoc(d)
      setDraft(d.data)
      setRaw(JSON.stringify(d.data, null, 2))
      setEditing(false)
      setError(null)
    } catch (e: any) {
      setError(e.message)
    }
  }

  async function remove() {
    if (!confirm(`Delete "${doc?.data.name}" and its relations? This cannot be undone.`)) return
    try {
      await del(`/api/fs/${typeKey}/${id}`)
      nav(`/inventory/${typeKey}`)
    } catch (e: any) {
      setError(e.message)
    }
  }

  if (!doc || !type) return <div>{error ? <ErrorNote error={error} /> : <p className="muted">Loading…</p>}</div>

  // Discovery's per-department counts are shown on the profile tab (and in
  // the JSON), not as raw attributes here.
  const profileOnly = ['departmentUsers', 'departmentDevices', 'departmentMacs', 'activeUsersPeriodDays']
  const extra = Object.keys(doc.data).filter((k) => !type.fields.some((f) => f.key === k) && !profileOnly.includes(k))
  const grouped = relationTypes
    .map((rt) => ({ rt, items: relations.filter((r) => r.type === rt.key) }))
    .filter((g) => g.items.length > 0)

  return (
    <div>
      <div className="fs-head" style={{ borderLeftColor: type.colour }}>
        <div>
          <TypeBadge type={type.key} />
          <h1>{doc.data.name}</h1>
          <p className="muted small">Updated {timeAgo(doc.updatedAt)} · version {doc.version}</p>
        </div>
        <div className="fs-head-right">
          <Completeness value={completeness(type, doc.data)} size="ring" />
          {can('inventory:write') && !editing && <button className="btn primary" onClick={() => { setEditing(true); setTab('overview') }}>Edit</button>}
          {can('inventory:delete') && <button className="btn danger ghost" onClick={remove}>Delete</button>}
        </div>
      </div>
      <ErrorNote error={error} />
      <div className="tabs">
        {(['overview', 'profile', 'impact', 'relations', 'sources', 'graph', 'attributes', 'history'] as const).filter((t) => (t !== 'profile' || PROFILE_TYPES.includes(type.key)) && (t !== 'sources' || links.length > 0)).map((t) => (
          <button key={t} className={tab === t ? 'on' : ''} onClick={() => setTab(t)}>
            {t === 'relations' ? `Relations (${relations.length})` : t === 'graph' ? 'Dependency graph' : t === 'attributes' ? 'All attributes (JSON)' : t === 'profile' ? 'Patching, usage and functions' : t === 'impact' ? 'What depends on it' : t[0].toUpperCase() + t.slice(1)}
          </button>
        ))}
      </div>

      {tab === 'overview' && !editing && links.length > 0 && (
        <div className="disc-banner">
          Kept up to date by discovery:{' '}
          {links.map((l) => (
            <span key={l.id} className="src-chip" title={`Key: ${l.key}`}>
              {l.source} · seen {timeAgo(l.lastSeen)}{l.missingSince && <strong className="missing"> · missing since {timeAgo(l.missingSince)}</strong>}
            </span>
          ))}
          <span className="muted small"> Fields a person sets are not overwritten by discovery without review.</span>
        </div>
      )}
      {tab === 'overview' && !editing && <LifecycleStrip data={doc.data} />}
      {tab === 'profile' && (profile ? <AppProfile p={profile} /> : <p className="muted">Loading…</p>)}
      {tab === 'impact' && <IntentPanel type={typeKey} id={id} />}
      {tab === 'sources' && <SourcesPanel type={typeKey} id={id} onChanged={() => void load()} />}
      {tab === 'overview' && (
        <section className="card">
          {editing ? (
            <>
              <FieldGrid type={type} data={draft} onChange={setDraft} />
              <div className="modal-foot">
                <button className="btn" onClick={() => { setDraft(doc.data); setEditing(false) }}>Cancel</button>
                <button className="btn primary" onClick={() => save(draft)} disabled={!draft.name}>Save</button>
              </div>
            </>
          ) : (
            <dl className="facts">
              {type.fields.map((f) => (
                <div key={f.key} className={f.type === 'textarea' ? 'span2' : ''}>
                  <dt>{f.label}{f.recommended && <i className="rec">●</i>}<ProvBadge p={prov[f.key]} /></dt>
                  <dd>
                    {f.type === 'url' && /^https?:\/\//i.test(String(doc.data[f.key] ?? '')) ? <a href={doc.data[f.key]} target="_blank" rel="noopener noreferrer">{doc.data[f.key]}</a> : display(doc.data[f.key]) || <span className="muted">—</span>}
                  </dd>
                </div>
              ))}
              {extra.map((k) => (
                <div key={k}>
                  <dt>{k} <span className="muted small">(custom)</span><ProvBadge p={prov[k]} /></dt>
                  <dd>{display(doc.data[k])}</dd>
                </div>
              ))}
            </dl>
          )}
        </section>
      )}

      {tab === 'relations' && (
        <section className="card">
          <div className="card-head">
            <h2>Relations</h2>
            {can('inventory:write') && <button className="btn small primary" onClick={() => setAdding(true)}>＋ Add relation</button>}
          </div>
          {relations.length === 0 && <p className="muted">No relations yet. Record what this runs on, depends on and exchanges data with.</p>}
          {grouped.map(({ rt, items }) => (
            <div key={rt.key} className="rel-group">
              {['out', 'in'].map((d) => {
                const list = items.filter((r) => r.direction === d)
                if (list.length === 0) return null
                return (
                  <div key={d}>
                    <h3>{doc.data.name} {relationLabel(rt.key, d as 'out' | 'in')}</h3>
                    <ul>
                      {list.map((r) => (
                        <li key={r.id}>
                          <FactSheetLink type={r.otherType} id={r.otherId} name={r.otherName} />
                          {r.description && <span className="muted"> — {r.description}</span>}
                          {r.redundancyGroup && <span className="pill" title={`Needs one of the relations in group ${r.redundancyGroup}`}>one of: {r.redundancyGroup}</span>}
                          {r.canBeRedundant && can('inventory:write') && (
                            <button className="link-btn small" title="Redundancy group: needs one of several" onClick={async () => {
                              const g = prompt('Redundancy group: give the same name to each of several it needs one of. Leave empty for none.', r.redundancyGroup ?? '')
                              if (g === null) return
                              await put(`/api/relations/${r.id}`, { redundancyGroup: g }); void load()
                            }}>{r.redundancyGroup ? 'change group' : 'redundant?'}</button>
                          )}
                          {r.source && <span className="src-chip small" title="Created by discovery">{r.source}</span>}
                          {can('inventory:write') && (
                            <button className="icon-btn" aria-label="Remove relation" title="Remove relation"
                              onClick={async () => { await del(`/api/relations/${r.id}`); void load() }}>×</button>
                          )}
                        </li>
                      ))}
                    </ul>
                  </div>
                )
              })}
            </div>
          ))}
        </section>
      )}

      {tab === 'graph' && (
        <section className="card">
          <div className="card-head">
            <h2>Dependencies around {doc.data.name}</h2>
            <label className="inline">Depth
              <select value={depth} onChange={(e) => setDepth(Number(e.target.value))}>
                {[1, 2, 3, 4].map((n) => <option key={n}>{n}</option>)}
              </select>
            </label>
            <Link to={`/graph?root=${typeKey}/${id}`} className="btn small ghost">Open in graph explorer</Link>
          </div>
          {graph && (graph.nodes.length <= 1 ? <p className="muted">No dependencies recorded yet.</p> : (
            <GraphView data={graph} rootId={`${typeKey}/${id}`} onOpen={(t, d) => nav(`/fs/${t}/${d}`)} height={520} />
          ))}
        </section>
      )}

      {tab === 'attributes' && (
        <section className="card">
          <p className="muted">Fact sheets are schemaless documents: add any attribute here. Keys must start with a letter and use letters, digits and underscores.</p>
          <textarea className="code" rows={18} value={raw} onChange={(e) => setRaw(e.target.value)} readOnly={!can('inventory:write')} spellCheck={false} />
          {can('inventory:write') && (
            <div className="modal-foot">
              <button className="btn primary" onClick={() => {
                try {
                  const parsed = JSON.parse(raw)
                  if (typeof parsed !== 'object' || Array.isArray(parsed) || parsed === null) throw new Error('Must be a JSON object')
                  void save(parsed)
                } catch (e: any) {
                  setError('Invalid JSON: ' + e.message)
                }
              }}>Save attributes</button>
            </div>
          )}
        </section>
      )}

      {tab === 'history' && (
        <section className="card">
          <table className="table">
            <thead><tr><th>When</th><th>Who</th><th>What</th><th>Detail</th></tr></thead>
            <tbody>
              {history.map((h, i) => h.kind === 'event' ? (
                <tr key={i}>
                  <td className="nowrap">{new Date(h.at).toLocaleString('en-GB')}</td>
                  <td>{h.alert?.source ?? h.ticket?.system ?? 'Taisclann'}</td>
                  <td className="hist-event">{eventLabel(h.type)}</td>
                  <td>{h.severity && <span className={`sev sev-${h.severity}`}>{h.severity}</span>} {h.title ?? h.alert?.title ?? ''}{h.ticket?.number ? ` (${h.ticket.number})` : ''}</td>
                </tr>
              ) : (
                <tr key={i}>
                  <td className="nowrap">{new Date(h.at).toLocaleString('en-GB')}</td>
                  <td>{h.actorName ?? '—'}</td>
                  <td>{h.action}</td>
                  <td>{(h.fields ?? []).join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {adding && <AddRelation type={typeKey} id={id} onClose={() => setAdding(false)} onAdded={() => { setAdding(false); void load() }} />}
    </div>
  )
}

const EVENT_LABELS: Record<string, string> = {
  'finding.opened': 'Finding opened', 'finding.changed': 'Finding changed', 'finding.resolved': 'Finding resolved',
  'alert.received': 'Alert received', 'ticket.created': 'Ticket raised', 'ticket.closed_unresolved': 'Ticket closed, finding remains',
  'lifecycle.changed': 'Lifecycle changed', 'review.waiting': 'Waiting for review',
}
function eventLabel(t: string) {
  return EVENT_LABELS[t] ?? t
}
