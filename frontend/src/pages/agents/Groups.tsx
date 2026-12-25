import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { del, post, put } from '../../api'
import { useApp } from '../../context'
import { ErrorNote, Modal } from '../../components/ui'
import { COLLECT_LABELS, loadGroups, type Group } from './shared'

const blank: Group = { id: '', name: '', description: '', everyHours: 6, collect: { services: true, network: true, software: true, patch: true }, updates: 'auto', probes: 0 }

function GroupForm({ group, serverVersion, onSaved }: { group: Group; serverVersion: string; onSaved: () => void }) {
  const [g, setG] = useState<Group>(group)
  const [error, setError] = useState<string | null>(null)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    try {
      if (group.id) await put(`/api/agent-groups/${group.id}`, g)
      else await post('/api/agent-groups', g)
      onSaved()
    } catch (err: any) { setError(err.message) }
  }
  return (
    <form onSubmit={submit} className="form-col">
      <ErrorNote error={error} />
      <label>Name<input value={g.name} onChange={(e) => setG({ ...g, name: e.target.value })} required autoFocus placeholder="Production servers" /></label>
      <label>Description<input value={g.description} onChange={(e) => setG({ ...g, description: e.target.value })} /></label>
      <label>Report every (hours)<input type="number" min={1} max={168} value={g.everyHours} onChange={(e) => setG({ ...g, everyHours: +e.target.value })} /></label>
      <fieldset className="checks">
        <legend>What the probes read, besides the host itself</legend>
        {COLLECT_LABELS.map(([k, label]) => (
          <label key={k} className="check"><input type="checkbox" checked={g.collect[k]} onChange={(e) => setG({ ...g, collect: { ...g.collect, [k]: e.target.checked } })} /> {label}</label>
        ))}
      </fieldset>
      <fieldset className="checks">
        <legend>Updates</legend>
        <label className="check"><input type="radio" checked={g.updates === 'auto'} onChange={() => setG({ ...g, updates: 'auto' })} /> Keep up to date: install version {serverVersion} on the next check, checked against Taisclann's signature</label>
        <label className="check"><input type="radio" checked={g.updates === 'hold'} onChange={() => setG({ ...g, updates: 'hold' })} /> Hold at the version they run now</label>
      </fieldset>
      <p className="muted small">To update in stages, hold your production group, let a test group update, then switch production to keep up to date.</p>
      <div className="modal-foot"><button className="btn primary" type="submit">Save</button></div>
    </form>
  )
}

export default function Groups() {
  const { can } = useApp()
  const [groups, setGroups] = useState<Group[]>([])
  const [serverVersion, setServerVersion] = useState('')
  const [editing, setEditing] = useState<Group | null>(null)
  const [error, setError] = useState<string | null>(null)
  const load = useCallback(() => { loadGroups().then((r) => { setGroups(r.groups); setServerVersion(r.serverVersion) }).catch((e) => setError(e.message)) }, [])
  useEffect(load, [load])
  const manage = can('collectors:manage')
  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Groups</h1>
          <p className="muted">Each probe is in one group. A group says how often its probes report, what they read, and whether they update themselves. Changes reach the probes within 15 minutes.</p>
        </div>
        {manage && <button className="btn primary" onClick={() => setEditing(blank)}>＋ New group</button>}
      </div>
      <ErrorNote error={error} />
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Group</th><th>Probes</th><th>Reports every</th><th>Reads</th><th>Updates</th><th></th></tr></thead>
          <tbody>
            {groups.map((g) => (
              <tr key={g.id}>
                <td><strong>{g.name}</strong>{g.description && <div className="muted small">{g.description}</div>}</td>
                <td><Link to={`/agents/probes?group=${g.id}`}>{g.probes}</Link></td>
                <td>{g.everyHours} {g.everyHours === 1 ? 'hour' : 'hours'}</td>
                <td className="small">{COLLECT_LABELS.filter(([k]) => g.collect[k]).map(([, l]) => l).join(', ') || 'the host only'}</td>
                <td className="small">{g.updates === 'auto' ? `Kept up to date (${serverVersion})` : 'Held'}</td>
                <td className="right nowrap">
                  {manage && <button className="btn small ghost" onClick={() => setEditing(g)}>Edit</button>}
                  {manage && g.id !== 'default' && <button className="btn small ghost danger" onClick={() => confirm(`Delete ${g.name}? Its probes move to ${groups[0]?.name ?? 'the default group'}.`) && del(`/api/agent-groups/${g.id}`).then(load, (e) => setError(e.message))}>Delete</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {editing && (
        <Modal title={editing.id ? `Edit ${editing.name}` : 'New group'} onClose={() => setEditing(null)}>
          <GroupForm group={editing} serverVersion={serverVersion} onSaved={() => { setEditing(null); load() }} />
        </Modal>
      )}
    </div>
  )
}
