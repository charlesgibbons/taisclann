import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { get } from '../api'
import { useApp } from '../context'
import { Empty, ErrorNote } from '../components/ui'

interface OrgNode {
  id: string
  name: string
  level?: string
  kind?: string
  head?: string
  code?: string
  headcount?: number
  departmentNames?: string[]
  parent?: string
  uses: number
  owns: number
}

const LEVEL_COLOURS = ['#1f5f8b', '#1e7268', '#5b3f86', '#8a5400', '#4a5960', '#7a4a35']

export default function Organisation() {
  const { can } = useApp()
  const [levels, setLevels] = useState<string[]>([])
  const [nodes, setNodes] = useState<OrgNode[]>([])
  const [error, setError] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [closed, setClosed] = useState<Set<string>>(new Set())
  const [q, setQ] = useState('')

  useEffect(() => {
    get<{ levels: string[]; nodes: OrgNode[] }>('/api/organisation/tree')
      .then((r) => { setLevels(r.levels); setNodes(r.nodes); setLoaded(true) })
      .catch((e) => setError(e.message))
  }, [])

  const children = useMemo(() => {
    const m = new Map<string, OrgNode[]>()
    const ids = new Set(nodes.map((n) => n.id))
    for (const n of nodes) {
      const p = n.parent && ids.has(n.parent) ? n.parent : ''
      if (!m.has(p)) m.set(p, [])
      m.get(p)!.push(n)
    }
    const rank = (n: OrgNode) => {
      const i = levels.indexOf(n.level ?? '')
      return i < 0 ? 99 : i
    }
    for (const list of m.values()) list.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name))
    return m
  }, [nodes, levels])

  // With a search, show the matches and the path down to them.
  const visible = useMemo(() => {
    const term = q.trim().toLowerCase()
    if (!term) return null
    const byId = new Map(nodes.map((n) => [n.id, n]))
    const keep = new Set<string>()
    for (const n of nodes) {
      const hay = [n.name, n.head, n.code, ...(n.departmentNames ?? [])].join(' ').toLowerCase()
      if (hay.includes(term)) {
        for (let at: OrgNode | undefined = n, i = 0; at && i < 50; at = at.parent ? byId.get(at.parent) : undefined, i++) keep.add(at.id)
      }
    }
    return keep
  }, [q, nodes])

  const colour = (level?: string) => {
    const i = levels.indexOf(level ?? '')
    return i < 0 ? '#6c757d' : LEVEL_COLOURS[i % LEVEL_COLOURS.length]
  }
  const toggle = (id: string) => setClosed((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n })

  const render = (parent: string, depth: number): ReactNode => {
    const list = (children.get(parent) ?? []).filter((n) => !visible || visible.has(n.id))
    if (list.length === 0) return null
    return (
      <ul className={depth === 0 ? 'org-tree' : 'org-children'}>
        {list.map((n) => {
          const kids = (children.get(n.id) ?? []).length
          const open = !closed.has(n.id) || !!visible
          return (
            <li key={n.id}>
              <div className="org-row">
                {kids > 0
                  ? <button className="org-toggle" aria-expanded={open} aria-label={(open ? 'Collapse ' : 'Expand ') + n.name} onClick={() => toggle(n.id)}>{open ? '▾' : '▸'}</button>
                  : <span className="org-toggle" aria-hidden="true" />}
                {n.level && <span className="org-level" style={{ background: colour(n.level) }}>{n.level}</span>}
                <Link to={`/fs/organisation/${n.id}`} className="org-name">{n.name}</Link>
                {n.code && <span className="muted small">{n.code}</span>}
                <span className="org-meta muted small">
                  {n.head && <span>{n.head}</span>}
                  {n.headcount ? <span>{n.headcount.toLocaleString('en-GB')} staff</span> : null}
                  {n.uses > 0 && <span title="Applications and SaaS it uses">uses {n.uses}</span>}
                  {n.owns > 0 && <span title="Applications and SaaS it owns">owns {n.owns}</span>}
                  {kids > 0 && !open && <span>{kids} below</span>}
                </span>
              </div>
              {open && render(n.id, depth + 1)}
            </li>
          )
        })}
      </ul>
    )
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Organisation</h1>
          <p className="muted">
            Every organisation in the register, placed by its “is part of” relations, with how many applications each uses and owns.
            {can('metamodel:manage') && <> Rename the levels in the <Link to="/admin/metamodel">metamodel</Link>, on the Organisation type&apos;s Level field.</>}
          </p>
        </div>
        <div className="head-actions">
          {can('inventory:write') && <Link className="btn" to="/inventory/organisation">All organisations</Link>}
        </div>
      </div>
      <ErrorNote error={error} />
      {levels.length > 0 && (
        <div className="chip-row org-legend" aria-label="Levels">
          {levels.map((l) => <span key={l} className="org-level" style={{ background: colour(l) }}>{l}</span>)}
        </div>
      )}
      {loaded && nodes.length === 0 ? (
        <Empty title="No organisations yet">
          Add your organisation and its divisions as Organisation fact sheets, link them with “is part of”
          {can('settings:manage') && <>, or try a <Link to="/admin/starter-packs">demo pack</Link></>}.
        </Empty>
      ) : (
        <section className="card">
          <div className="row">
            <input className="search" type="search" placeholder="Find a division, team, head or department name" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Find in the tree" />
            <button className="btn small ghost" onClick={() => setClosed(new Set())}>Expand all</button>
            <button className="btn small ghost" onClick={() => setClosed(new Set(nodes.filter((n) => (children.get(n.id) ?? []).length > 0 && n.parent).map((n) => n.id)))}>Collapse all</button>
          </div>
          {render('', 0)}
          {visible && visible.size === 0 && <p className="muted">Nothing matches.</p>}
        </section>
      )}
    </div>
  )
}
