import { BrowserRouter, NavLink, Route, Routes, useLocation } from 'react-router-dom'
import { useApi } from './api'
import { Icon } from './components/ui'
import Overview from './pages/Overview'
import ThreatDetection from './pages/ThreatDetection'
import Explainability from './pages/Explainability'
import FederatedNetwork from './pages/FederatedNetwork'
import TrustCenter from './pages/TrustCenter'
import Incidents from './pages/Incidents'
import Research from './pages/Research'
import Models from './pages/Models'
import LiveMonitoring from './pages/LiveMonitoring'
import SystemInfo from './pages/SystemInfo'
import AttackLab from './pages/AttackLab'
import Hunt from './pages/Hunt'
import ModelHealth from './pages/ModelHealth'

const NAV = [
  { section: 'Operations', items: [
    { to: '/', label: 'Security Overview', icon: 'shield', end: true },
    { to: '/monitoring', label: 'Live Monitoring', icon: 'activity' },
    { to: '/incidents', label: 'Incident Management', icon: 'alert' },
    { to: '/hunt', label: 'Threat Hunting', icon: 'radar', badge: 'NEW' },
  ] },
  { section: 'Detection', items: [
    { to: '/detect', label: 'Threat Detection', icon: 'target' },
    { to: '/xai', label: 'Explainable AI', icon: 'brain' },
    { to: '/lab', label: 'Attack Scenario Lab', icon: 'beaker', badge: 'NEW' },
  ] },
  { section: 'Federation', items: [
    { to: '/trust', label: 'Trust Center', icon: 'trust', badge: 'NEW' },
    { to: '/federation', label: 'Federated Network', icon: 'network' },
  ] },
  { section: 'Research', items: [
    { to: '/research', label: 'Research & Experiments', icon: 'flask' },
    { to: '/models', label: 'Models & Performance', icon: 'cube' },
    { to: '/health', label: 'Model Health & Drift', icon: 'activity', badge: 'NEW' },
  ] },
  { section: 'System', items: [
    { to: '/system', label: 'System Information', icon: 'info' },
  ] },
]
const TITLES = Object.fromEntries(NAV.flatMap(s => s.items.map(i => [i.to, i.label])))
TITLES['/trust'] = 'Federated Intelligence & Trust Center'
TITLES['/hunt'] = 'Threat Hunting & Forensics'
TITLES['/health'] = 'Model Health & Drift Observatory'

function Sidebar() {
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-mark"><Icon name="shield" size={17} /></div>
        <div>
          <div className="brand-name">TrustMesh</div>
          <div className="brand-sub">Federated · Explainable · Trusted</div>
        </div>
      </div>
      <nav aria-label="Main">
        {NAV.map(s => (
          <div className="nav-section" key={s.section}>
            <div className="nav-section-title">{s.section}</div>
            {s.items.map(i => (
              <NavLink key={i.to} to={i.to} end={i.end} className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                <Icon name={i.icon} />{i.label}{i.badge && <span className="nav-new">{i.badge}</span>}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>
      <div className="sidebar-foot">
        8 frozen XGBoost clients · probability-level ensemble aggregation (not FedAvg)
      </div>
    </aside>
  )
}

function Topbar() {
  const loc = useLocation()
  const health = useApi('/api/health', { interval: 15000 })
  const mon = useApi('/api/monitoring/status', { interval: 5000 })
  const ok = health.data?.models_loaded
  const active = (mon.data?.sessions || []).filter(s => s.is_active)
  const sim = active.some(s => s.simulated)
  return (
    <header className="topbar">
      <div className="topbar-title">{TITLES[loc.pathname] || 'TrustMesh'}</div>
      <div className="topbar-spacer" />
      {active.length > 0 && (
        <span className={`badge ${sim ? 'badge-sim' : 'badge-good'}`} title="Active monitoring sessions">
          <Icon name="activity" size={12} />{active.length} session{active.length > 1 ? 's' : ''} active{sim ? ' · includes SIMULATED' : ''}
        </span>
      )}
      <span className={`badge ${health.error ? 'badge-critical' : ok ? 'badge-good' : 'badge-medium'}`}>
        <Icon name={health.error ? 'x' : 'check'} size={12} />
        {health.error ? 'API offline' : ok ? `API online · ${health.data.num_clients} clients` : 'Connecting…'}
      </span>
    </header>
  )
}

export default function App() {
  return (
    <BrowserRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <div className="shell">
        <Sidebar />
        <div className="main">
          <Topbar />
          <main className="content">
            <Routes>
              <Route path="/" element={<Overview />} />
              <Route path="/monitoring" element={<LiveMonitoring />} />
              <Route path="/incidents" element={<Incidents />} />
              <Route path="/detect" element={<ThreatDetection />} />
              <Route path="/xai" element={<Explainability />} />
              <Route path="/trust" element={<TrustCenter />} />
              <Route path="/federation" element={<FederatedNetwork />} />
              <Route path="/research" element={<Research />} />
              <Route path="/models" element={<Models />} />
              <Route path="/system" element={<SystemInfo />} />
              <Route path="/lab" element={<AttackLab />} />
              <Route path="/hunt" element={<Hunt />} />
              <Route path="/health" element={<ModelHealth />} />
              <Route path="*" element={<Overview />} />
            </Routes>
          </main>
        </div>
      </div>
    </BrowserRouter>
  )
}
