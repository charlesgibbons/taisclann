import { useCallback, useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { get, type GraphData } from '../api'
import { useApp } from '../context'
import GraphView, { type LayoutName } from '../components/GraphView'
import { ErrorNote, TypeBadge } from '../components/ui'

export default function Graph() {
  const { types, relationTypes } = useApp()
  const [params, setParams] = useSearchParams()
  const nav = useNavigate()
  const root = params.get('root') ?? ''
  const [rootName, setRootName] = useState('')
  const [depth, setDepth] = useState(2)
  const [direction, setDirection] = useState('both')
  const [shownTypes, setShownTypes] = useState<string[]>([])
  const [shownRels, setShownRels] = useState<string[]>([])
  const [layout, setLayout] = useState<LayoutName>('dagre')
  const [labels, setLabels] = useState(true)
  const [data, setData] = useState<GraphData | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [q, setQ] = useState('')
  const [hits, setHits] = useState<{ type: string; id: string; name: string }[]>([])

  useEffect(() => {
    const p = new URLSearchParams({ depth: String(depth), direction })
    if (root) p.set('root', root)
    if (shownTypes.length) p.set('types', shownTypes.join(','))
    if (shownRels.length) p.set('relations', shownRels.join(','))
    get<GraphData>(`/api/graph?${p}`)
      .then((g) => {
        setData(g)
        setError(null)
        if (root) setRootName(g.nodes.find((n) => n.id === root)?.name ?? '')
      })
      .catch((e) => setError(e.message))
  }, [root, depth, direction, shownTypes, shownRels])

  useEffect(() => {
    if (q.trim().length < 2) return setHits([])
    const t = setTimeout(() => get<typeof hits>(`/api/search?q=${encodeURIComponent(q)}`).then(setHits).catch(() => {}), 200)
    return () => clearTimeout(t)
  }, [q])

  const open = useCallback((t: string, d: string) => nav(`/fs/${t}/${d}`), [nav])
  const toggle = (list: string[], set: (v: string[]) => void, k: string) => set(list.includes(k) ? list.filter((x) => x !== k) : [...list, k])

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Dependency graph</h1>
          <p className="muted">
            {root ? <>Centred on <strong>{rootName}</strong>. </> : 'The whole estate. '}
            Hover to highlight neighbours, click to open a fact sheet. Red rings mark business-critical (C1) items.
          </p>
        </div>
        {root && <button className="btn" onClick={() => setParams({})}>Show whole estate</button>}
      </div>
      <div className="graph-layout">
        <aside className="card graph-side">
          <label>
            Focus on
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search a fact sheet…" />
          </label>
          {hits.length > 0 && (
            <div className="pick-list">
              {hits.map((h) => (
                <button key={h.type + h.id} onClick={() => { setParams({ root: `${h.type}/${h.id}` }); setQ(''); setHits([]) }}>
                  <TypeBadge type={h.type} small /> {h.name}
                </button>
              ))}
            </div>
          )}
          {root && (
            <>
              <label>Depth
                <select value={depth} onChange={(e) => setDepth(Number(e.target.value))}>{[1, 2, 3, 4, 5, 6].map((n) => <option key={n}>{n}</option>)}</select>
              </label>
              <label>Direction
                <select value={direction} onChange={(e) => setDirection(e.target.value)}>
                  <option value="both">Both ways</option>
                  <option value="out">What it depends on (downstream)</option>
                  <option value="in">What depends on it (impact)</option>
                </select>
              </label>
            </>
          )}
          <label>Layout
            <select value={layout} onChange={(e) => setLayout(e.target.value as LayoutName)}>
              <option value="dagre">Layered (left to right)</option>
              <option value="cose">Force-directed</option>
              <option value="concentric">Concentric (by connections)</option>
              <option value="breadthfirst">Tree</option>
            </select>
          </label>
          <label className="check"><input type="checkbox" checked={labels} onChange={(e) => setLabels(e.target.checked)} /> Relation labels</label>
          <fieldset>
            <legend>Fact sheet types {shownTypes.length > 0 && <button className="link" onClick={() => setShownTypes([])}>all</button>}</legend>
            {types.map((t) => (
              <label key={t.key} className="check">
                <input type="checkbox" checked={shownTypes.length === 0 || shownTypes.includes(t.key)}
                  onChange={() => toggle(shownTypes.length === 0 ? types.map((x) => x.key) : shownTypes, setShownTypes, t.key)} />
                <i className="dot" style={{ background: t.colour }} /> {t.plural}
              </label>
            ))}
          </fieldset>
          <fieldset>
            <legend>Relations {shownRels.length > 0 && <button className="link" onClick={() => setShownRels([])}>all</button>}</legend>
            {relationTypes.map((r) => (
              <label key={r.key} className="check">
                <input type="checkbox" checked={shownRels.length === 0 || shownRels.includes(r.key)}
                  onChange={() => toggle(shownRels.length === 0 ? relationTypes.map((x) => x.key) : shownRels, setShownRels, r.key)} />
                {r.label}
              </label>
            ))}
          </fieldset>
        </aside>
        <section className="card graph-main">
          <ErrorNote error={error} />
          {data && data.truncated && <div className="note">The graph was limited to 1,500 nodes. Focus on a fact sheet or filter types to see more detail.</div>}
          {data && (data.nodes.length === 0 ? <p className="muted">Nothing to show yet.</p> :
            <GraphView data={data} layout={layout} rootId={root || undefined} onOpen={open} height="calc(100vh - 230px)" showEdgeLabels={labels} />)}
          {data && <p className="muted small">{data.nodes.length} nodes · {data.edges.length} relations</p>}
        </section>
      </div>
    </div>
  )
}
