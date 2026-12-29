import { StrictMode, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { AppProvider, useApp } from './context'
import Layout from './components/Layout'
import { Login, Setup } from './pages/Auth'
import Dashboard from './pages/Dashboard'
import Inventory from './pages/Inventory'
import FactSheet from './pages/FactSheet'
import Graph from './pages/Graph'
import Reports from './pages/Reports'
import Discovery from './pages/Discovery'
import DiscoverySetup from './pages/DiscoverySetup'
import DiscoveredItem from './pages/DiscoveredItem'
import Connections, { ConnectionDetail } from './pages/Connections'
import ConnectWizard from './pages/ConnectWizard'
import Collectors from './pages/admin/Collectors'
import AgentsLayout from './pages/agents/AgentsLayout'
import AgentsOverview from './pages/agents/Overview'
import Probes from './pages/agents/Probes'
import Deploy from './pages/agents/Deploy'
import Groups from './pages/agents/Groups'
import Tokens from './pages/admin/Tokens'
import StarterPacks from './pages/admin/StarterPacks'
import Integrations from './pages/admin/Integrations'
import AiAssistants from './pages/admin/AiAssistants'
import Ask from './pages/Ask'
import Organisation from './pages/Organisation'
import Environments from './pages/Environments'
import AddHub from './pages/AddHub'
import { Account, Export, Findings, Import } from './pages/Data'
import ImportWizard from './pages/ImportWizard'
import { Audit, Metamodel, Roles, Settings, Users } from './pages/admin/Admin'
import { SignIn } from './pages/admin/SignIn'
import { SecurityData } from './pages/admin/SecurityData'
import './styles.css'

function Gate({ children }: { children: ReactNode }) {
  const { config, me, loading } = useApp()
  const loc = useLocation()
  // Wait for both the configuration and the session check before routing,
  // so a reload of a deep link is not bounced through the sign-in page.
  if (!config || (loading && !me)) return <div className="splash">Loading Taisclann…</div>
  if (config.needsSetup && loc.pathname !== '/setup') return <Navigate to="/setup" replace />
  if (!config.needsSetup && loc.pathname === '/setup') return <Navigate to="/" replace />
  if (!me && !config.needsSetup && loc.pathname !== '/login') {
    const next = loc.pathname + loc.search
    return <Navigate to={next === '/' ? '/login' : '/login?next=' + encodeURIComponent(next)} replace />
  }
  if (me && loc.pathname === '/login') {
    const next = new URLSearchParams(loc.search).get('next') ?? '/'
    // Only same-site paths, never another origin.
    return <Navigate to={/^\/(?![\/\\])[^\\]*$/.test(next) ? next : '/'} replace />
  }
  return <>{children}</>
}

function Need({ perm, children }: { perm: string; children: ReactNode }) {
  const { can } = useApp()
  return can(perm) ? <>{children}</> : <div className="empty"><h3>You do not have access to this page.</h3></div>
}

function NeedAny({ perms, children }: { perms: string[]; children: ReactNode }) {
  const { can } = useApp()
  return perms.some(can) ? <>{children}</> : <div className="empty"><h3>You do not have access to this page.</h3></div>
}

function App() {
  return (
    <Gate>
      <Routes>
        <Route path="/setup" element={<Setup />} />
        <Route path="/login" element={<Login />} />
        <Route element={<Layout />}>
          <Route index element={<Dashboard />} />
          <Route path="inventory/:type" element={<Inventory />} />
          <Route path="fs/:type/:id" element={<FactSheet />} />
          <Route path="graph" element={<Graph />} />
          <Route path="organisation" element={<Organisation />} />
          <Route path="ask" element={<Ask />} />
          <Route path="reports" element={<Reports />} />
          <Route path="discovery" element={<Need perm="ingest:review"><Discovery /></Need>} />
          <Route path="discovery/setup" element={<Need perm="ingest:review"><DiscoverySetup /></Need>} />
          <Route path="discovery/items/:id" element={<Need perm="ingest:review"><DiscoveredItem /></Need>} />
          <Route path="discovery/connections" element={<Need perm="ingest:review"><Connections /></Need>} />
          <Route path="discovery/connections/:name" element={<Need perm="ingest:review"><ConnectionDetail /></Need>} />
          <Route path="discovery/connect/:adapter" element={<Need perm="ingest:review"><ConnectWizard /></Need>} />
          <Route path="agents" element={<Need perm="ingest:review"><AgentsLayout /></Need>}>
            <Route index element={<AgentsOverview />} />
            <Route path="probes" element={<Probes />} />
            <Route path="collectors" element={<Collectors />} />
            <Route path="deploy" element={<Need perm="collectors:manage"><Deploy /></Need>} />
            <Route path="groups" element={<Groups />} />
          </Route>
          <Route path="admin/collectors" element={<Navigate to="/agents/collectors" replace />} />
          <Route path="admin/probes" element={<Navigate to="/agents/probes" replace />} />
          <Route path="admin/tokens" element={<Need perm="tokens:manage"><Tokens /></Need>} />
          <Route path="environments" element={<Environments />} />
          <Route path="add" element={<AddHub />} />
          <Route path="findings" element={<Need perm="findings:read"><Findings /></Need>} />
          <Route path="export" element={<Need perm="export:run"><Export /></Need>} />
          <Route path="import" element={<NeedAny perms={['import:run', 'ingest:review']}><Import /></NeedAny>} />
          <Route path="import/spreadsheet" element={<Need perm="ingest:review"><ImportWizard /></Need>} />
          <Route path="account" element={<Account />} />
          <Route path="admin/users" element={<Need perm="users:manage"><Users /></Need>} />
          <Route path="admin/roles" element={<Need perm="users:manage"><Roles /></Need>} />
          <Route path="admin/metamodel" element={<Need perm="metamodel:manage"><Metamodel /></Need>} />
          <Route path="admin/audit" element={<Need perm="audit:read"><Audit /></Need>} />
          <Route path="admin/settings" element={<Settings />} />
          <Route path="admin/sign-in" element={<Need perm="settings:manage"><SignIn /></Need>} />
          <Route path="admin/starter-packs" element={<Need perm="settings:manage"><StarterPacks /></Need>} />
          <Route path="admin/integrations" element={<Need perm="settings:manage"><Integrations /></Need>} />
          <Route path="admin/webhooks" element={<Navigate to="/admin/integrations" replace />} />
          <Route path="admin/ai-assistants" element={<Need perm="settings:manage"><AiAssistants /></Need>} />
          <Route path="admin/security-data" element={<Need perm="settings:manage"><SecurityData /></Need>} />
          <Route path="*" element={<div className="empty"><h3>Page not found</h3></div>} />
        </Route>
      </Routes>
    </Gate>
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter>
      <AppProvider>
        <App />
      </AppProvider>
    </BrowserRouter>
  </StrictMode>,
)
