import { useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { get, type Doc, type FactSheetType } from '../api'
import { useApp } from '../context'
import { NewFactSheet } from './Inventory'
import { ServerWizard } from './Environments'
import { Gallery } from './Connections'
import type { Manifest } from '../discoveryApi'

// The "Set up & add" hub: one place to configure the repository and to add
// anything to it.
export default function AddHub() {
  const { types, can } = useApp()
  const [params] = useSearchParams()
  const nav = useNavigate()
  const [creating, setCreating] = useState<FactSheetType | null>(null)
  const [wizard, setWizard] = useState(false)
  const [envs, setEnvs] = useState<Doc[]>([])
  const [adapters, setAdapters] = useState<Manifest[]>([])
  useEffect(() => { if (can('ingest:review')) get<{ items: Manifest[] }>('/api/adapters').then((r) => setAdapters(r.items)).catch(() => {}) }, [can])
  const welcome = params.get('welcome') === '1'

  useEffect(() => {
    get<{ items: Doc[] }>('/api/fs/environment?limit=500&sort=name').then((r) => setEnvs(r.items)).catch(() => {})
  }, [wizard])

  const groups = [...new Set(types.map((t) => t.group))]

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Set up &amp; add</h1>
          <p className="muted">Add things to the repository, bring data in, and configure how Taisclann works.</p>
        </div>
      </div>
      {welcome && (
        <div className="note welcome">
          <strong>You're set up.</strong> A good order: define your <Link to="/environments">environments</Link> and naming convention, add your most important applications, then record what they run on. The <Link to="/graph">dependency graph</Link> and <Link to="/findings">findings</Link> fill in as you go.
        </div>
      )}

      <h2>Add a fact sheet</h2>
      {groups.map((g) => (
        <div key={g} className="add-group">
          <h3>{g}</h3>
          <div className="add-cards">
            {types.filter((t) => t.group === g).map((t) => (
              <button key={t.key} className="add-card" style={{ borderLeftColor: t.colour }} onClick={() => setCreating(t)} disabled={!can('inventory:write')}>
                <strong>{t.label}</strong>
                <span>{t.description ?? `Add a ${t.label.toLowerCase()}`}</span>
              </button>
            ))}
          </div>
        </div>
      ))}

      <h2>Guided set-up</h2>
      <div className="add-cards">
        <button className="add-card accent" onClick={() => setWizard(true)} disabled={!can('inventory:write')}>
          <strong>Named server + DNS record</strong>
          <span>Generate a hostname from an environment's convention and create the server, its A record and relations together.</span>
        </button>
        <Link className="add-card accent" to="/environments">
          <strong>Environments &amp; naming</strong>
          <span>Production, staging and so on, each with a DNS suffix, network ranges and a naming pattern.</span>
        </Link>
        {can('import:run') && (
          <Link className="add-card accent" to="/import">
            <strong>Bulk import</strong>
            <span>Load a CSV or JSON file of applications, servers, licences and so on, or restore a Taisclann export.</span>
          </Link>
        )}
        {can('metamodel:manage') && (
          <Link className="add-card accent" to="/admin/metamodel">
            <strong>Fact sheet types &amp; fields</strong>
            <span>Change the metamodel: add types, fields, options and relation types. Data is schemaless, so nothing breaks.</span>
          </Link>
        )}
        {can('users:manage') && (
          <Link className="add-card accent" to="/admin/users">
            <strong>Invite people</strong>
            <span>Add users and give them roles. Connect single sign-on with OIDC.</span>
          </Link>
        )}
      </div>

      <h2>Automated discovery</h2>
      <p className="muted">Connect sources and Taisclann finds applications, servers, cloud resources and more. Nothing reaches the register until it is approved.
        {can('ingest:review') && <> New to discovery? The <Link to="/discovery/setup">set-up guide</Link> takes you through it. See <Link to="/discovery/connections">all connections</Link>{can('collectors:manage') && <> and <Link to="/agents/collectors">collectors</Link></>}.</>}</p>
      {can('ingest:review') ? <Gallery adapters={adapters} /> : <p className="muted">Ask an architect or administrator to connect discovery sources.</p>}

      {creating && <NewFactSheet type={creating} onClose={() => setCreating(null)} onCreated={(d) => nav(`/fs/${creating.key}/${d.id}`)} />}
      {wizard && <ServerWizard envs={envs} onClose={() => setWizard(false)} onDone={() => { setWizard(false); nav('/environments') }} />}
    </div>
  )
}
