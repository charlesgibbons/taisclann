import { NavLink, Outlet } from 'react-router-dom'
import { useApp } from '../../context'

/** The Agents section: everything Taisclann runs on other machines. */
export default function AgentsLayout() {
  const { can } = useApp()
  return (
    <div>
      <nav className="tabs agent-tabs" aria-label="Agents">
        <NavLink to="/agents" end>Overview</NavLink>
        <NavLink to="/agents/probes">Probes</NavLink>
        <NavLink to="/agents/collectors">Collectors</NavLink>
        {can('collectors:manage') && <NavLink to="/agents/deploy">Deploy</NavLink>}
        <NavLink to="/agents/groups">Groups</NavLink>
      </nav>
      <Outlet />
    </div>
  )
}
