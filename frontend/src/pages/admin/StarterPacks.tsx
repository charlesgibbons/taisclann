import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { get, post } from '../../api'
import { timeAgo, useApp } from '../../context'
import { ErrorNote, FactSheetLink, Modal } from '../../components/ui'

interface Installed { at: string; by: string; version: number; records: number; matched: number; relations: number }
interface PackSummary {
  key: string
  name: string
  kind: 'demo' | 'baseline'
  sector: string
  version: number
  summary: string
  counts: Record<string, number>
  records: number
  relations: number
  installed: Installed | null
}
interface Preview extends PackSummary {
  description: string
  problems?: string[]
  organisationLevels?: string[]
  currentLevels?: string[]
  fieldsToAdd: Record<string, { key: string; label: string }[]>
  missingTypes?: string[]
  clashes: { type: string; name: string }[]
}
interface Ref { type: string; id: string; name: string }
interface Removal {
  remove: number
  removeByType: Record<string, number>
  changed: Ref[]
  linked: Ref[]
  gone: number
  relations: number
  matched: number
}

function Counts({ counts }: { counts: Record<string, number> }) {
  const { typeOf } = useApp()
  const rows = Object.entries(counts).sort((a, b) => b[1] - a[1])
  return (
    <div className="chip-row">
      {rows.map(([t, n]) => <span key={t} className="chip pack-count">{n} {(n === 1 ? typeOf(t)?.label : typeOf(t)?.plural) ?? t}</span>)}
    </div>
  )
}

export default function StarterPacks() {
  const { reloadMetamodel, typeOf } = useApp()
  const [list, setList] = useState<PackSummary[]>([])
  const [error, setError] = useState<string | null>(null)
  const [preview, setPreview] = useState<Preview | null>(null)
  const [removal, setRemoval] = useState<{ pack: PackSummary; plan: Removal; everything: boolean } | null>(null)
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState<string | null>(null)

  const load = useCallback(() => {
    get<PackSummary[]>('/api/packs').then(setList).catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])

  const open = (p: PackSummary) => {
    setError(null)
    get<Preview>(`/api/packs/${p.key}`).then(setPreview).catch((e) => setError(e.message))
  }
  const planRemoval = (p: PackSummary, everything: boolean) => {
    setError(null)
    get<Removal>(`/api/packs/${p.key}/removal${everything ? '?everything=true' : ''}`)
      .then((plan) => setRemoval({ pack: p, plan, everything }))
      .catch((e) => setError(e.message))
  }
  const install = async () => {
    if (!preview) return
    setBusy(true)
    try {
      const r = await post<{ records: number; matched: number; relations: number }>(`/api/packs/${preview.key}/install`)
      setDone(`${preview.name} is installed: ${r.records} records and ${r.relations} relations added` +
        (r.matched ? `, and ${r.matched} records you already had linked in.` : '.'))
      setPreview(null)
      await reloadMetamodel()
      load()
    } catch (e: any) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }
  const remove = async () => {
    if (!removal) return
    setBusy(true)
    try {
      const r = await post<{ removed: number; changed: Ref[]; linked: Ref[] }>(`/api/packs/${removal.pack.key}/remove`, { everything: removal.everything })
      const kept = r.changed.length + r.linked.length
      setDone(`Removed ${r.removed} records from ${removal.pack.name}.` + (kept ? ` ${kept} kept because they were changed or linked to your own records.` : ''))
      setRemoval(null)
      await reloadMetamodel()
      load()
    } catch (e: any) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  const anotherInstalled = (key: string) => list.some((p) => p.key !== key && p.installed)

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Starter packs</h1>
          <p className="muted">
            A demo pack fills Taisclann with a made-up organisation&apos;s estate, so you can see the reports, findings, graph and discovery
            working before you add your own. Every record it adds is noted, and removing the pack takes them away again.
          </p>
        </div>
      </div>
      <ErrorNote error={error} />
      {done && <div className="notice">{done} <Link to="/organisation">See the organisation tree</Link>.</div>}

      <div className="pack-cards">
        {list.map((p) => (
          <section key={p.key} className="card pack-card">
            <div className="pack-card-head">
              <h2>{p.name}</h2>
              <span className={'pill ' + (p.kind === 'demo' ? 'pill-demo' : 'pill-baseline')}>{p.kind === 'demo' ? 'Demo' : 'Baseline'}</span>
            </div>
            <p className="muted small">{p.sector}</p>
            <p>{p.summary}</p>
            <Counts counts={p.counts} />
            {p.installed ? (
              <>
                <p className="small">
                  Installed {timeAgo(p.installed.at)} by {p.installed.by}: {p.installed.records} records
                  {p.installed.matched > 0 && <>, {p.installed.matched} already here</>}.
                </p>
                <div className="row">
                  <button className="btn" onClick={() => open(p)}>Details</button>
                  <button className="btn danger" onClick={() => planRemoval(p, false)}>Remove…</button>
                </div>
              </>
            ) : (
              <div className="row">
                <button className="btn primary" onClick={() => open(p)}>Preview and install…</button>
              </div>
            )}
          </section>
        ))}
      </div>

      <p className="muted small">
        Demo records are tagged with their pack on each fact sheet. Use a demo in a test instance, or remove it before you load real data:
        records you change, or link to your own, are kept when you remove the pack unless you choose to remove everything.
      </p>

      {preview && (
        <Modal title={preview.name} onClose={() => setPreview(null)} wide>
          <p>{preview.description}</p>
          <Counts counts={preview.counts} />
          {preview.organisationLevels && preview.organisationLevels.length > 0 && (
            <>
              <h3>Organisation levels</h3>
              <p className="small">
                {preview.currentLevels?.length ? <>From <em>{preview.currentLevels.join(' → ')}</em> to </> : null}
                <strong>{preview.organisationLevels.join(' → ')}</strong>
              </p>
            </>
          )}
          {Object.keys(preview.fieldsToAdd ?? {}).length > 0 && (
            <>
              <h3>Fields it adds</h3>
              <ul className="small">
                {Object.entries(preview.fieldsToAdd).map(([t, fs]) => (
                  <li key={t}><strong>{typeOf(t)?.plural ?? t}:</strong> {fs.map((f) => f.label).join(', ')}</li>
                ))}
              </ul>
            </>
          )}
          {preview.problems && preview.problems.length > 0 && (
            <>
              <h3>Problems to find</h3>
              <ul className="small">{preview.problems.map((x) => <li key={x}>{x}</li>)}</ul>
            </>
          )}
          {preview.clashes.length > 0 && (
            <div className="note small">
              {preview.clashes.length} of its records share a name with ones you already have ({preview.clashes.slice(0, 4).map((c) => c.name).join(', ')}
              {preview.clashes.length > 4 ? '…' : ''}). Those are not added again: the pack links to yours, and leaves them in place when it is removed.
            </div>
          )}
          {anotherInstalled(preview.key) && !preview.installed && (
            <div className="note small">Another pack is installed. Both estates will sit side by side, and this one renames the organisation levels.</div>
          )}
          {preview.missingTypes && preview.missingTypes.length > 0 && (
            <ErrorNote error={`This instance no longer has the ${preview.missingTypes.join(', ')} fact sheet types the pack needs.`} />
          )}
          <div className="modal-foot">
            <button className="btn" onClick={() => setPreview(null)}>Close</button>
            {!preview.installed && (
              <button className="btn primary" disabled={busy || (preview.missingTypes?.length ?? 0) > 0} onClick={install}>
                {busy ? 'Installing…' : `Install ${preview.name}`}
              </button>
            )}
          </div>
        </Modal>
      )}

      {removal && (
        <Modal title={`Remove ${removal.pack.name}`} onClose={() => setRemoval(null)} wide>
          <p>
            This deletes <strong>{removal.plan.remove}</strong> records and {removal.plan.relations} relations
            {removal.plan.matched > 0 && <>; the {removal.plan.matched} records that were already here stay</>}.
          </p>
          <Counts counts={removal.plan.removeByType} />
          {(removal.plan.changed.length > 0 || removal.plan.linked.length > 0) && (
            <>
              <h3>Kept</h3>
              <ul className="small">
                {removal.plan.changed.map((r) => <li key={r.id}><FactSheetLink type={r.type} id={r.id} name={r.name} />: changed since it was installed</li>)}
                {removal.plan.linked.map((r) => <li key={r.id}><FactSheetLink type={r.type} id={r.id} name={r.name} />: your own records link to it</li>)}
              </ul>
            </>
          )}
          <label className="check">
            <input type="checkbox" checked={removal.everything} onChange={(e) => planRemoval(removal.pack, e.target.checked)} />
            Remove everything the pack added, including records that were changed or linked to, and those links
          </label>
          <p className="muted small">
            Fields the pack added go too if no record still uses them, and the organisation levels go back to what they were if nobody has renamed them.
            Discovered items that matched a demo record go back to the review queue.
          </p>
          <div className="modal-foot">
            <button className="btn" onClick={() => setRemoval(null)}>Cancel</button>
            <button className="btn danger" disabled={busy} onClick={remove}>{busy ? 'Removing…' : `Remove ${removal.plan.remove} records`}</button>
          </div>
        </Modal>
      )}
    </div>
  )
}
