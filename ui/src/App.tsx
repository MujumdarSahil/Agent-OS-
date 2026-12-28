import { BrowserRouter, Routes, Route, NavLink } from 'react-router-dom'
import { useCallback, useState, useEffect, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  LayoutDashboard, Bot, Wrench, Users, Target, Wand2, Shield, Package, Cpu, LayoutGrid,
  Settings as SettingsIcon, Server, Key, Lock, LogOut, Workflow, Gauge, ListChecks, Hand,
  Zap, ShieldAlert, ChevronDown, ChevronRight, Bell, Mail, ClipboardCheck, BookOpen, Plug,
  Network, FileCheck2,
} from 'lucide-react'
import { getHealth, getOfflineStatus } from './api/client'
import { getOverview } from './api/flows'
import { getAuthStatus, getMe, ROLE_LABEL, type Capability, type Me } from './api/auth'
import { WorkspaceSwitcher } from './pages/Workspaces'
import AuthGate from './components/AuthGate'
import { AuthProvider, useAuth } from './components/AuthContext'
import ThemeProvider from './theme/ThemeProvider'
import Dashboard from './pages/Dashboard'
import Agents from './pages/Agents'
import Tools from './pages/Tools'
import Squads from './pages/Squads'
import MCPServers from './pages/MCPServers'
import Providers from './pages/Providers'
import Missions from './pages/Missions'
import RunDetail from './pages/RunDetail'
import Builder from './pages/Builder'
import Governance from './pages/Governance'
import Packaging from './pages/Packaging'
import Templates from './pages/Templates'
import Settings from './pages/Settings'
import Flows from './pages/Flows'
import FlowEditor from './pages/FlowEditor'
import DescribeFlow from './pages/DescribeFlow'
import Overview from './pages/Overview'
import Runs from './pages/Runs'
import Approvals from './pages/Approvals'
import ReviewQueue from './pages/ReviewQueue'
import Triggers from './pages/Triggers'
import SecurityLog from './pages/SecurityLog'
import AuditLog from './pages/AuditLog'
import Metrics from './pages/Metrics'
import Alerts from './pages/Alerts'
import NotificationChannels from './pages/NotificationChannels'
import Knowledge from './pages/Knowledge'
import Connections from './pages/Connections'
import Integrations from './pages/Integrations'
import Packs from './pages/Packs'
import EmailApproval from './pages/EmailApproval'
import DataMap from './pages/DataMap'
import Compliance from './pages/Compliance'
import CompanyRules from './pages/CompanyRules'

// 3.4: `cap` hides pages the role cannot use (display only; the server refuses them anyway)
interface NavItem { to: string; icon: ReactNode; label: string; cap?: Capability }

// 2.4e: menu by purpose. v1 pages stay reachable under "Classic (v1)", collapsed by default.
const NAV_GROUPS: { title: string; items: NavItem[] }[] = [
  { title: 'Watch', items: [
    { to: '/', icon: <Gauge size={15}/>, label: 'Overview' },
    { to: '/metrics', icon: <Gauge size={15}/>, label: 'Metrics' },
    { to: '/alerts', icon: <Bell size={15}/>, label: 'Alerts' },
  ] },
  { title: 'Work', items: [
    { to: '/runs', icon: <ListChecks size={15}/>, label: 'Runs' },
    { to: '/approvals', icon: <Hand size={15}/>, label: 'Approvals' },
    { to: '/review', icon: <ClipboardCheck size={15}/>, label: 'Review queue' },
  ] },
  { title: 'Build', items: [
    { to: '/flows', icon: <Workflow size={15}/>, label: 'Flows' },
    { to: '/agents', icon: <Bot size={15}/>, label: 'Agents' },
    { to: '/squads', icon: <Users size={15}/>, label: 'Squads' },
    { to: '/triggers', icon: <Zap size={15}/>, label: 'Triggers' },
    { to: '/knowledge', icon: <BookOpen size={15}/>, label: 'Knowledge' },
    { to: '/packs', icon: <Package size={15}/>, label: 'Packs', cap: 'build' },
  ] },
  { title: 'Connect', items: [
    { to: '/providers', icon: <Key size={15}/>, label: 'Models & keys' },
    { to: '/tools', icon: <Wrench size={15}/>, label: 'Tools' },
    { to: '/mcp-servers', icon: <Server size={15}/>, label: 'MCP servers', cap: 'admin' },
    { to: '/notifications', icon: <Mail size={15}/>, label: 'Notification channels', cap: 'admin' },
    { to: '/settings/connections', icon: <Plug size={15}/>, label: 'Connections', cap: 'build' },
    { to: '/settings/integrations', icon: <Plug size={15}/>, label: 'Integrations', cap: 'self' },
  ] },
  { title: 'Govern', items: [
    { to: '/security', icon: <ShieldAlert size={15}/>, label: 'Security log' },
    { to: '/audit', icon: <Shield size={15}/>, label: 'Audit log', cap: 'admin' },
    { to: '/data-map', icon: <Network size={15}/>, label: 'Data map', cap: 'admin' },
    { to: '/compliance', icon: <FileCheck2 size={15}/>, label: 'Compliance', cap: 'admin' },
    { to: '/settings/company-rules', icon: <Shield size={15}/>, label: 'Company rules' },  // 6.1
  ] },
  { title: 'System', items: [{ to: '/settings', icon: <SettingsIcon size={15}/>, label: 'Settings' }] },
]

const CLASSIC: NavItem[] = [
  { to: '/classic/dashboard', icon: <LayoutDashboard size={15}/>, label: 'Dashboard' },
  { to: '/missions', icon: <Target size={15}/>, label: 'Missions' },
  { to: '/templates', icon: <LayoutGrid size={15}/>, label: 'Templates' },
  { to: '/builder', icon: <Wand2 size={15}/>, label: 'Builder' },
  { to: '/governance', icon: <Shield size={15}/>, label: 'Governance' },
  { to: '/packaging', icon: <Package size={15}/>, label: 'Packaging' },
]

const navTestId = (to: string) => (to === '/' ? 'nav-overview' : `nav-${to.slice(1).split('/').join('-')}`)

function NavItems({ items }: { items: NavItem[] }) {
  const { can } = useAuth()
  return (
    <>
      {items.filter(n => !n.cap || can(n.cap)).map(n => (
        <NavLink
          key={n.to}
          to={n.to}
          end={n.to === '/'}
          data-testid={navTestId(n.to)}
          className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}
        >
          {n.icon} {n.label}
        </NavLink>
      ))}
    </>
  )
}

/** Footer card: deployment mode and version (from the overview endpoint; fetched once, no polling). */
function ModeCard({ version }: { version: string }) {
  const q = useQuery({ queryKey: ['overview', '24h'], queryFn: () => getOverview('24h'), staleTime: 60_000 })
  const mode = q.data?.mode
  return (
    <div data-testid="mode-card" style={{ padding: '10px 12px', background: 'var(--bg-hover)', borderRadius: 'var(--radius-md)', fontSize: 11, marginBottom: 8 }}>
      <div data-testid="mode-label" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
        {mode === 'platform' ? 'Platform' : mode === 'standalone' ? 'Standalone · local only' : 'Mode unknown'}
      </div>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', color: 'var(--text-secondary)', marginTop: 4 }}>
        <span style={{ display: 'flex', alignItems: 'center', gap: 6 }} data-testid="version-label">
          <Cpu size={12}/> AgentOS · v{q.data?.version ?? version}
        </span>
        <span style={{ color: 'var(--accent-teal)', display: 'flex', alignItems: 'center', gap: 4 }}>
          <Lock size={10} /> Signed in
        </span>
      </div>
    </div>
  )
}

/** 3.4: user menu (name, role, logout). */
function UserMenu() {
  const { me, logout } = useAuth()
  if (!me) return null
  return (
    <div data-testid="user-menu" style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '6px 8px', fontSize: 12 }}>
      <div style={{ minWidth: 0, flex: 1 }}>
        <div data-testid="user-name" style={{ fontWeight: 600, color: 'var(--text-primary)', overflow: 'hidden', textOverflow: 'ellipsis' }}>
          {me.display_name || me.username}
        </div>
        <div data-testid="user-role" style={{ color: 'var(--text-muted)' }}>{me.role ? ROLE_LABEL[me.role] : 'No workspace'}</div>
        <WorkspaceSwitcher />
      </div>
      <button id="logout-btn" data-testid="logout-btn" onClick={() => void logout()} className="btn btn-ghost btn-sm"
              style={{ color: 'var(--text-muted)', fontSize: 12, padding: '4px 8px' }} title="Log out">
        <LogOut size={13}/> Log out
      </button>
    </div>
  )
}

type Phase = { kind: 'loading' } | { kind: 'setup' } | { kind: 'login' } | { kind: 'ready'; me: Me } | { kind: 'error' }

export default function App() {
  const [phase, setPhase] = useState<Phase>({ kind: 'loading' })

  const check = useCallback(() => {
    getAuthStatus()
      .then(s => (s.setup_required ? setPhase({ kind: 'setup' }) : getMe().then(me => setPhase({ kind: 'ready', me }))))
      .catch(err => setPhase(err?.response?.status === 401 ? { kind: 'login' } : { kind: 'error' }))
  }, [])
  useEffect(check, [check])
  const signedOut = useCallback(() => setPhase({ kind: 'login' }), [])

  if (phase.kind === 'loading') return <div className="empty-state">Loading…</div>
  if (phase.kind === 'error') {
    return <div className="empty-state">Cannot reach the AgentOS server. <button className="btn btn-ghost btn-sm" onClick={check}>Retry</button></div>
  }
  if (phase.kind !== 'ready') {
    return <AuthGate mode={phase.kind} onAuthenticated={me => setPhase({ kind: 'ready', me })} />
  }
  return (
    <AuthProvider initial={phase.me} onSignedOut={signedOut}>
      <Shell />
    </AuthProvider>
  )
}

function Shell() {
  const [version, setVersion] = useState('2.0.0a1')
  const [classicOpen, setClassicOpen] = useState(false)

  const offlineQ = useQuery({
    queryKey: ['system-offline-status'],
    queryFn: getOfflineStatus,
    staleTime: 30_000,
  })

  useEffect(() => {
    getHealth()
      .then(h => {
        if (h.version) setVersion(h.version)
      })
      .catch(err => console.error('Error fetching health/version:', err))
  }, [])

  return (
    <BrowserRouter>
      <ThemeProvider>
      <div className="app-shell">
        <a href="#main-content" className="skip-link" data-testid="skip-link">Skip to main content</a>
        <aside className="sidebar" aria-label="Main navigation">
          <div className="sidebar-logo">
            <h1>Agent<span style={{ color: 'var(--accent-brand)' }}>OS</span></h1>
            <p>Core Resource Management (v2)</p>
          </div>
          <nav className="sidebar-nav" data-testid="sidebar-nav" aria-label="Pages">
            {NAV_GROUPS.map(g => (
              <div key={g.title} data-testid={`nav-group-${g.title.toLowerCase()}`}>
                <span className="nav-section">{g.title}</span>
                <NavItems items={g.items} />
              </div>
            ))}
            <button
              className="nav-section nav-section-toggle"
              data-testid="nav-classic-toggle"
              aria-expanded={classicOpen}
              onClick={() => setClassicOpen(o => !o)}
            >
              {classicOpen ? <ChevronDown size={11}/> : <ChevronRight size={11}/>} Classic (v1)
            </button>
            {classicOpen && <div data-testid="nav-group-classic"><NavItems items={CLASSIC} /></div>}
          </nav>
          <div style={{ padding: '0 12px', marginTop: 8 }}>
            <ModeCard version={version} />
            <UserMenu />
          </div>
        </aside>

        <main className="main-content" id="main-content" tabIndex={-1}>
          {offlineQ.data?.offline_mode && (
            <div
              data-testid="offline-mode-banner"
              style={{
                background: 'rgb(var(--rgb-amber) / 0.15)',
                color: 'var(--accent-amber)',
                border: '1px solid rgb(var(--rgb-amber) / 0.4)',
                padding: '8px 14px',
                borderRadius: 'var(--radius-md, 6px)',
                marginBottom: 16,
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                fontSize: 13,
                fontWeight: 600,
              }}
            >
              <ShieldAlert size={16} /> Offline mode: no internet connections
            </div>
          )}
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/runs" element={<Runs />} />
            <Route path="/approvals" element={<Approvals />} />
            <Route path="/review" element={<ReviewQueue />} />
            <Route path="/triggers" element={<Triggers />} />
            <Route path="/knowledge" element={<Knowledge />} />
            <Route path="/knowledge/:kbId" element={<Knowledge />} />
            <Route path="/security" element={<SecurityLog />} />
            <Route path="/audit" element={<AuditLog />} />
            <Route path="/data-map" element={<DataMap />} />
            <Route path="/compliance" element={<Compliance />} />
            <Route path="/metrics" element={<Metrics />} />
            <Route path="/alerts" element={<Alerts />} />
            <Route path="/notifications" element={<NotificationChannels />} />
            <Route path="/classic/dashboard" element={<Dashboard />} />
            <Route path="/agents" element={<Agents />} />
            <Route path="/squads" element={<Squads />} />
            <Route path="/crews" element={<Squads />} /> {/* Backward compatibility alias */}
            <Route path="/tools" element={<Tools />} />
            <Route path="/mcp-servers" element={<MCPServers />} />
            <Route path="/providers" element={<Providers />} />
            <Route path="/missions" element={<Missions />} />
            <Route path="/templates" element={<Templates />} />
            <Route path="/runs/:runId" element={<RunDetail />} />
            <Route path="/builder" element={<Builder />} />
            <Route path="/flows" element={<Flows />} />
            <Route path="/flows/describe" element={<DescribeFlow />} />
            <Route path="/flows/:flowId" element={<FlowEditor />} />
            <Route path="/governance" element={<Governance />} />
            <Route path="/packaging" element={<Packaging />} />
            <Route path="/packs" element={<Packs />} />
            <Route path="/settings" element={<Settings />} />
            <Route path="/settings/connections" element={<Connections />} />
            <Route path="/settings/integrations" element={<Integrations />} />
            <Route path="/settings/company-rules" element={<CompanyRules />} />
            <Route path="/approvals/r" element={<EmailApproval />} />
          </Routes>
        </main>
      </div>
      </ThemeProvider>
    </BrowserRouter>
  )
}
