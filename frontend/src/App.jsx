import { BrowserRouter, Routes, Route, NavLink } from 'react-router-dom'
import PredictPage from './pages/PredictPage'
import MonitorPage from './pages/MonitorPage'
import VisualizationsPage from './pages/VisualizationsPage'
import AboutPage from './pages/AboutPage'
import ModelsPage from './pages/ModelsPage'

function Navbar() {
  return (
    <nav className="navbar">
      <div className="navbar-inner">
        <NavLink to="/" className="navbar-brand">
          <div className="logo-icon">⛨</div>
          <span>FedXAI-IDS</span>
        </NavLink>
        <ul className="navbar-links">
          <li><NavLink to="/" className={({isActive}) => isActive ? 'active' : ''} end>Predict</NavLink></li>
          <li><NavLink to="/monitor" className={({isActive}) => isActive ? 'active' : ''}>Monitor</NavLink></li>
          <li><NavLink to="/models" className={({isActive}) => isActive ? 'active' : ''}>Models</NavLink></li>
          <li><NavLink to="/visualizations" className={({isActive}) => isActive ? 'active' : ''}>Visualizations</NavLink></li>
          <li><NavLink to="/about" className={({isActive}) => isActive ? 'active' : ''}>About</NavLink></li>

        </ul>
      </div>
    </nav>
  )
}

function App() {
  return (
    <BrowserRouter>
      <Navbar />
      <Routes>
        <Route path="/" element={<PredictPage />} />
        <Route path="/monitor" element={<MonitorPage />} />
        <Route path="/models" element={<ModelsPage />} />
        <Route path="/visualizations" element={<VisualizationsPage />} />

        <Route path="/about" element={<AboutPage />} />
      </Routes>
    </BrowserRouter>
  )
}

export default App
