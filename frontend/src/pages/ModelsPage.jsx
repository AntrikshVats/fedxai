import { useState, useEffect } from 'react'

const API_BASE = '/api'

function ModelsPage() {
  const [globalStatus, setGlobalStatus] = useState(null)
  const [models, setModels] = useState([])
  const [weights, setWeights] = useState([])
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState(null)
  const [successMsg, setSuccessMsg] = useState(null)

  useEffect(() => {
    fetchModelsStatus()
  }, [])

  const fetchModelsStatus = async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await fetch(`${API_BASE}/models/status`)
      if (!res.ok) throw new Error('Failed to fetch models status')
      const data = await res.json()
      
      setGlobalStatus(data.global_status)
      setModels(data.models || [])
      setWeights(data.models ? data.models.map(m => m.weight) : [])
    } catch (err) {
      console.error(err)
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  const handleWeightChange = (index, newValue) => {
    const updatedWeights = [...weights]
    updatedWeights[index] = parseFloat(newValue)
    setWeights(updatedWeights)
  }

  const handleSaveWeights = async () => {
    setSaving(true)
    setError(null)
    setSuccessMsg(null)
    try {
      const res = await fetch(`${API_BASE}/models/weights`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ weights, save_to_disk: false })
      })
      if (!res.ok) {
        const errorData = await res.json()
        throw new Error(errorData.detail || 'Failed to save weights')
      }
      setSuccessMsg('Aggregation weights updated successfully!')
      setTimeout(() => setSuccessMsg(null), 3000)
    } catch (err) {
      console.error(err)
      setError(err.message)
    } finally {
      setSaving(false)
    }
  }

  const handleReloadModels = async () => {
    setLoading(true)
    setError(null)
    setSuccessMsg(null)
    try {
      const res = await fetch(`${API_BASE}/models/reload`, { method: 'POST' })
      if (!res.ok) {
        const errorData = await res.json()
        throw new Error(errorData.detail || 'Failed to reload models')
      }
      setSuccessMsg('Models reloaded from disk!')
      setTimeout(() => setSuccessMsg(null), 3000)
      await fetchModelsStatus()
    } catch (err) {
      console.error(err)
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  if (loading && models.length === 0) {
    return (
      <div className="page-container">
        <div className="loading-overlay">
          <div className="spinner"></div>
          <p>Loading models state...</p>
        </div>
      </div>
    )
  }

  return (
    <div className="page-container">
      <div className="models-header-section">
        <div>
          <h1 className="models-title">Federated Models Management</h1>
          <p className="models-subtitle">View client models status and adjust aggregation weights dynamically.</p>
        </div>
        <div className="models-actions">
          <button 
            onClick={handleReloadModels} 
            className="btn btn-outline"
            disabled={loading}
          >
            {loading ? <span className="spinner"></span> : '↻ Reload from Disk'}
          </button>
          <button 
            onClick={handleSaveWeights} 
            className="btn btn-primary"
            disabled={saving || loading}
          >
            {saving ? <span className="spinner"></span> : '💾 Save Weights'}
          </button>
        </div>
      </div>

      {error && (
        <div className="error-banner animate-fade-in">
          <span>⚠ {error}</span>
          <button onClick={() => setError(null)} className="btn-close">×</button>
        </div>
      )}

      {successMsg && (
        <div className="success-banner animate-fade-in">
          <span>✓ {successMsg}</span>
        </div>
      )}

      <div className="global-status-card card">
        <div className="status-indicator">
          <div className={`status-dot ${globalStatus === 'healthy' ? 'healthy' : 'error'}`}></div>
          <span className="status-text">
            System Status: <strong>{globalStatus === 'healthy' ? 'Healthy' : 'Error'}</strong>
          </span>
        </div>
        <div className="status-details">
          Loaded Clients: <strong>{models.length} / 8</strong>
        </div>
      </div>

      <div className="client-models-grid">
        {models.map((model, idx) => (
          <div key={model.client_id} className="client-card card">
            <div className="client-card-header">
              <h3>Client Node {model.client_id}</h3>
              <span className={`badge ${model.loaded ? 'badge-green' : 'badge-red'}`}>
                {model.loaded ? 'Online' : 'Offline'}
              </span>
            </div>
            
            <div className="weight-control">
              <label>Aggregation Weight</label>
              <div className="weight-display">{(weights[idx] || 0).toFixed(3)}</div>
              <input 
                type="range" 
                min="0" 
                max="1" 
                step="0.01" 
                value={weights[idx] || 0} 
                onChange={(e) => handleWeightChange(idx, e.target.value)}
                className="weight-slider"
              />
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}

export default ModelsPage
