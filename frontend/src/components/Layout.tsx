import { useEffect, useRef, useState } from 'react'
import { TwoStepRequired } from './TwoStep'
import { useLocation } from 'react-router-dom'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { get, post } from '../api'
import { useApp } from '../context'
import { TypeBadge } from './ui'

function Search() {
  const [q, setQ] = useState('')
  const [hits, setHits] = useState<{ type: string; id: string; name: string }[]>([])
  const [open, setOpen] = useState(false)
  const nav = useNavigate()
  const box = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (q.trim().length < 2) {
      setHits([])
      return
    }
    const t = setTimeout(() => {
      get<typeof hits>(`/api/search?q=${encodeURIComponent(q)}`).then(setHits).catch(() => setHits([]))
    }, 200)
    return () => clearTimeout(t)
  }, [q])

  useEffect(() => {
    const close = (e: MouseEvent) => box.current && !box.current.contains(e.target as Node) && setOpen(false)
    document.addEventListener('mousedown', close)
    return () => document.removeEventListener('mousedown', close)
  }, [])

  return (
    <div className="search" ref={box}>
      <input
        placeholder="Search fact sheets…"
        value={q}
        onChange={(e) => {
          setQ(e.target.value)
          setOpen(true)
        }}
        onFocus={() => setOpen(true)}
        aria-label="Search fact sheets"
      />
      {open && hits.length > 0 && (
        <div className="search-results">
          {hits.map((h) => (
            <button
              key={h.type + h.id}
              onClick={() => {
                setOpen(false)
                setQ('')
                nav(`/fs/${h.type}/${h.id}`)
              }}
            >
              <TypeBadge type={h.type} small /> {h.name}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

export default function Layout() {
  const { me, can, on, types, refresh } = useApp()
  const nav = useNavigate()
  const loc = useLocation()
  const [pending, setPending] = useState(0)
  // On narrow screens the menu slides in over the page.
  const [menuOpen, setMenuOpen] = useState(false)
  useEffect(() => setMenuOpen(false), [loc.pathname, loc.search])
  useEffect(() => {
    if (!menuOpen) return
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setMenuOpen(false) }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [menuOpen])
  useEffect(() => {
    if (!can('ingest:review') || !on('discovery')) return
    get<Record<string, number>>('/api/discovery/summary').then((s) => setPending((s.pending ?? 0) + (s.conflicts ?? 0))).catch(() => {})
  }, [can, on, loc.pathname, loc.search])
  const groups = [...new Set(types.map((t) => t.group))]
  if (me?.mfaSetupRequired) return <TwoStepRequired />

  async function logout() {
    await post('/api/auth/logout').catch(() => {})
    await refresh()
    nav('/login')
  }

  return (
    <div className="shell">
      {menuOpen && <div className="nav-backdrop" onClick={() => setMenuOpen(false)} aria-hidden />}
      <aside id="main-menu" className={'sidebar' + (menuOpen ? ' open' : '')}>
        <div className="brand">
          <svg width="26" height="26" viewBox="0 0 32 32" aria-hidden><rect width="32" height="32" rx="7" fill="#24345f" /><path d="M8 10h16M8 16h16M8 22h10" stroke="#4fc3a1" strokeWidth="3" strokeLinecap="round" /><circle cx="23" cy="22" r="3" fill="#f2b134" /></svg>
          <div>
            <strong>Taisclann</strong>
            <small>{me?.organisationName}</small>
          </div>
        </div>
        <nav>
          <NavLink to="/" end>Dashboard</NavLink>
          <NavLink to="/ask">Ask</NavLink>
          <NavLink to="/reports">Reports</NavLink>
          <NavLink to="/organisation">Organisation</NavLink>
          <NavLink to="/graph">Dependency graph</NavLink>
          <NavLink to="/environments">Environments &amp; DNS</NavLink>
          {can('findings:read') && <NavLink to="/findings">Findings</NavLink>}
          {can('inventory:write') && <NavLink to="/add" className="nav-add">＋ Set up &amp; add</NavLink>}
          {groups.map((g) => (
            <div key={g} className="nav-group">
              <span>{g}</span>
              {types.filter((t) => t.group === g).map((t) => (
                <NavLink key={t.key} to={`/inventory/${t.key}`}>
                  <i className="dot" style={{ background: t.colour }} />
                  {t.plural}
                </NavLink>
              ))}
            </div>
          ))}
          <div className="nav-group">
            <span>Data</span>
            {can('export:run') && on('transfer') && <NavLink to="/export">Export</NavLink>}
            {((can('import:run') && on('transfer')) || (can('ingest:review') && on('connections'))) && <NavLink to="/import">Import</NavLink>}
            {can('ingest:review') && on('discovery') && <NavLink to="/discovery">Discovery{pending > 0 && <span className="nav-count">{pending}</span>}</NavLink>}
            {can('ingest:review') && (on('agents') || on('collectors')) && <NavLink to="/agents">Agents</NavLink>}
          </div>
          {(can('users:manage') || can('audit:read') || can('metamodel:manage') || can('settings:manage') || can('tokens:manage') || can('collectors:manage')) && (
            <div className="nav-group">
              <span>Administration</span>
              {can('users:manage') && <NavLink to="/admin/users">Users</NavLink>}
              {can('users:manage') && <NavLink to="/admin/roles">Roles &amp; permissions</NavLink>}
              {can('settings:manage') && <NavLink to="/admin/sign-in">Sign-in &amp; identity</NavLink>}
              {can('settings:manage') && on('intel') && <NavLink to="/admin/security-data">Security data</NavLink>}
              {can('settings:manage') && on('packs') && <NavLink to="/admin/starter-packs">Starter packs</NavLink>}
              {can('tokens:manage') && <NavLink to="/admin/tokens">API tokens</NavLink>}
              {can('settings:manage') && on('webhooks') && <NavLink to="/admin/integrations">Integrations</NavLink>}
              {can('settings:manage') && on('mcp') && <NavLink to="/admin/ai-assistants">AI assistants</NavLink>}
              {can('metamodel:manage') && <NavLink to="/admin/metamodel">Metamodel</NavLink>}
              {can('audit:read') && <NavLink to="/admin/audit">Audit log</NavLink>}
              <NavLink to="/admin/settings">Settings &amp; security</NavLink>
            </div>
          )}
          <div className="nav-group nav-narrow">
            <span>You</span>
            <NavLink to="/account">{me?.displayName || 'Your account'}</NavLink>
          </div>
        </nav>
      </aside>
      <div className="main">
        <header className="topbar">
          <button className="menu-btn" aria-label="Menu" aria-expanded={menuOpen} aria-controls="main-menu" onClick={() => setMenuOpen((o) => !o)}>
            <svg width="22" height="22" viewBox="0 0 24 24" aria-hidden><path d="M4 6h16M4 12h16M4 18h16" stroke="currentColor" strokeWidth="2" strokeLinecap="round" /></svg>
          </button>
          <Search />
          <div className="user">
            <NavLink to="/account" className="user-name">{me?.displayName}</NavLink>
            <button className="btn ghost" onClick={logout}>Sign out</button>
          </div>
        </header>
        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
