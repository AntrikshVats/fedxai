import { useState, useEffect, useRef } from 'react'

const API_BASE = '/api'

function MonitorPage() {
  const [interfaces, setInterfaces] = useState([])
  const [selectedInterface, setSelectedInterface] = useState(null)
  const [isMonitoring, setIsMonitoring] = useState(false)
  const [sessionId, setSessionId] = useState(null)
  const [status, setStatus] = useState(null)
  const [flows, setFlows] = useState([])
  const [predictions, setPredictions] = useState([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const pollInterval = useRef(null)

  // Load available interfaces on mount
  useEffect(() => {
    fetchInterfaces()
  }, [])

  // Set up polling when monitoring
  useEffect(() => {
    if (isMonitoring && sessionId) {
      pollInterval.current = setInterval(() => {
        fetchStatus()
        fetchFlows()
        fetchPredictions()
      }, 2000) // Poll every 2 seconds
      return () => clearInterval(pollInterval.current)
    }
  }, [isMonitoring, sessionId])

  const fetchInterfaces = async () => {
    try {
      const res = await fetch(`${API_BASE}/monitoring/interfaces`)
      const data = await res.json()
      console.log('Interfaces response:', data)
      
      if (data.interfaces && data.interfaces.length > 0) {
        setInterfaces(data.interfaces)
        setSelectedInterface(data.interfaces[0])
        setError(null)
      } else {
        setError(
          data.error ? 
          `Failed to detect interfaces: ${data.error}. ${data.message || ''}` : 
          'No network interfaces found. Ensure Npcap/WinPcap is installed and you have Administrator privileges.'
        )
      }
    } catch (err) {
      console.error('Fetch error:', err)
      setError(`Failed to load interfaces: ${err.message}`)
    }
  }

  const startMonitoring = async () => {
    if (!selectedInterface) {
      setError('Please select an interface')
      return
    }

    setLoading(true)
    setError(null)

    try {
      const res = await fetch(`${API_BASE}/monitoring/start?interface=${encodeURIComponent(selectedInterface)}`, {
        method: 'POST'
      })
      const data = await res.json()
      if (!res.ok) throw new Error(data.detail || 'Failed to start monitoring')

      setSessionId(data.session_id)
      setIsMonitoring(true)
    } catch (err) {
      setError(`Failed to start monitoring: ${err.message}`)
    } finally {
      setLoading(false)
    }
  }

  const stopMonitoring = async () => {
    setLoading(true)
    setError(null)

    try {
      const res = await fetch(`${API_BASE}/monitoring/stop?session_id=${sessionId}`, {
        method: 'POST'
      })
      const data = await res.json()
      if (!res.ok) throw new Error(data.detail || 'Failed to stop monitoring')

      setIsMonitoring(false)
      setSessionId(null)
      setStatus(null)
      setFlows([])
      setPredictions([])
      if (pollInterval.current) clearInterval(pollInterval.current)
    } catch (err) {
      setError(`Failed to stop monitoring: ${err.message}`)
    } finally {
      setLoading(false)
    }
  }

  const fetchStatus = async () => {
    if (!sessionId) return
    try {
      const res = await fetch(`${API_BASE}/monitoring/status?session_id=${sessionId}`)
      const data = await res.json()
      if (res.ok) setStatus(data)
    } catch (err) {
      console.error('Status fetch error:', err)
    }
  }

  const fetchFlows = async () => {
    if (!sessionId) return
    try {
      const res = await fetch(`${API_BASE}/monitoring/flows?session_id=${sessionId}`)
      const data = await res.json()
      if (res.ok) {
        setFlows(Object.entries(data.flows || {}).map(([key, value]) => ({
          key,
          ...value
        })))
      }
    } catch (err) {
      console.error('Flows fetch error:', err)
    }
  }

  const fetchPredictions = async () => {
    if (!sessionId) return
    try {
      const res = await fetch(`${API_BASE}/monitoring/predictions?session_id=${sessionId}&limit=10`)
      const data = await res.json()
      if (res.ok) setPredictions(data.predictions || [])
    } catch (err) {
      console.error('Predictions fetch error:', err)
    }
  }

  const getThreatColor = (className) => {
    if (!className) return '#999'
    if (className === 'Normal_Traffic') return '#10b981' // green
    if (className === 'DDoS') return '#ef4444' // red
    if (className === 'DoS') return '#f97316' // orange
    if (className === 'Port Scanning') return '#f59e0b' // amber
    return '#6366f1' // indigo
  }

  const formatUptime = (seconds) => {
    if (!seconds) return '0s'
    const h = Math.floor(seconds / 3600)
    const m = Math.floor((seconds % 3600) / 60)
    const s = Math.floor(seconds % 60)
    if (h > 0) return `${h}h ${m}m`
    if (m > 0) return `${m}m ${s}s`
    return `${s}s`
  }

  return (
    <div className="page monitor-page">
      <div className="monitor-container">
        {/* Interface Selection */}
        <div className="monitor-section">
          <h2>Network Interface Selection</h2>
          <div className="interface-selector">
            <select
              value={selectedInterface || ''}
              onChange={(e) => setSelectedInterface(e.target.value)}
              disabled={isMonitoring}
              className="interface-select"
            >
              <option value="">-- Select Interface --</option>
              {interfaces.map((iface) => (
                <option key={iface} value={iface}>
                  {iface}
                </option>
              ))}
            </select>
            <button
              onClick={isMonitoring ? stopMonitoring : startMonitoring}
              disabled={loading || (!isMonitoring && !selectedInterface)}
              className={`btn-monitor ${isMonitoring ? 'btn-stop' : 'btn-start'}`}
            >
              {loading ? (
                <>
                  <span className="spinner"></span> {isMonitoring ? 'Stopping...' : 'Starting...'}
                </>
              ) : (
                isMonitoring ? '⏹ Stop Monitoring' : '▶ Start Monitoring'
              )}
            </button>
          </div>
        </div>

        {error && (
          <div className="error-banner">
            <span>⚠ {error}</span>
            <button onClick={() => setError(null)} className="btn-close">×</button>
          </div>
        )}

        {isMonitoring && status && (
          <div className="monitor-content">
            {/* Statistics Dashboard */}
            <div className="stats-grid">
              <div className="stat-card">
                <div className="stat-label">Status</div>
                <div className="stat-value">
                  <span className="status-badge active">● ACTIVE</span>
                </div>
              </div>
              <div className="stat-card">
                <div className="stat-label">Uptime</div>
                <div className="stat-value">{formatUptime(status.uptime_seconds)}</div>
              </div>
              <div className="stat-card">
                <div className="stat-label">Packets Captured</div>
                <div className="stat-value">{status.packet_count || 0}</div>
              </div>
              <div className="stat-card">
                <div className="stat-label">Threats Detected</div>
                <div className="stat-value threat-count" style={{ color: status.threat_count > 0 ? '#ef4444' : '#10b981' }}>
                  {status.threat_count || 0}
                </div>
              </div>
              <div className="stat-card">
                <div className="stat-label">Active Flows</div>
                <div className="stat-value">{status.active_flows || 0}</div>
              </div>
              <div className="stat-card">
                <div className="stat-label">Total Predictions</div>
                <div className="stat-value">{status.predictions_count || 0}</div>
              </div>
            </div>

            <div className="monitor-grid">
              {/* Recent Predictions */}
              <div className="monitor-section">
                <h3>Recent Predictions</h3>
                <div className="predictions-list">
                  {predictions.length === 0 ? (
                    <p className="empty-message">No predictions yet...</p>
                  ) : (
                    predictions.map((pred, idx) => (
                      <div key={idx} className="prediction-item">
                        <div className="prediction-header">
                          <span
                            className="prediction-class"
                            style={{ backgroundColor: getThreatColor(pred.predicted_class) }}
                          >
                            {pred.predicted_class}
                          </span>
                          <span className="prediction-confidence">
                            {((pred.confidence || 0) * 100).toFixed(1)}%
                          </span>
                        </div>
                        {pred.flow_info && (
                          <div className="prediction-flow">{pred.flow_info}</div>
                        )}
                        {pred.timestamp && (
                          <div className="prediction-time">
                            {new Date(pred.timestamp).toLocaleTimeString()}
                          </div>
                        )}
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* Active Flows */}
              <div className="monitor-section">
                <h3>Active Flows ({flows.length})</h3>
                <div className="flows-list">
                  {flows.length === 0 ? (
                    <p className="empty-message">No active flows...</p>
                  ) : (
                    flows.slice(0, 10).map((flow) => (
                      <div key={flow.key} className="flow-item">
                        <div className="flow-info">
                          <div className="flow-key">{flow.key}</div>
                          {flow.packets && (
                            <div className="flow-detail">Packets: {flow.packets}</div>
                          )}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>
        )}

        {!isMonitoring && !selectedInterface && (
          <div className="empty-state">
            <div className="empty-icon">🔍</div>
            <h3>Select an Interface to Monitor</h3>
            <p>Choose a network interface from the dropdown above to start monitoring network traffic.</p>
          </div>
        )}

        {!isMonitoring && selectedInterface && interfaces.length > 0 && (
          <div className="empty-state">
            <div className="empty-icon">▶</div>
            <h3>Ready to Monitor</h3>
            <p>Click "Start Monitoring" to begin capturing traffic on {selectedInterface}</p>
          </div>
        )}
      </div>

      <style jsx>{`
        .monitor-page {
          padding: 20px;
          max-width: 1400px;
        }

        .monitor-container {
          background: #fff;
          border-radius: 8px;
          padding: 30px;
          box-shadow: 0 2px 8px rgba(0, 0, 0, 0.1);
        }

        .monitor-section {
          margin-bottom: 30px;
        }

        .monitor-section h2 {
          font-size: 20px;
          font-weight: 600;
          margin-bottom: 15px;
          color: #1f2937;
        }

        .monitor-section h3 {
          font-size: 16px;
          font-weight: 600;
          margin-bottom: 15px;
          color: #1f2937;
        }

        .interface-selector {
          display: flex;
          gap: 15px;
          align-items: center;
        }

        .interface-select {
          flex: 1;
          padding: 10px 15px;
          border: 1px solid #ddd;
          border-radius: 6px;
          font-size: 14px;
          background: #f9fafb;
          color: #1f2937;
          min-width: 200px;
        }

        .interface-select:disabled {
          background: #f3f4f6;
          color: #999;
          cursor: not-allowed;
        }

        .btn-monitor {
          padding: 10px 20px;
          border: none;
          border-radius: 6px;
          font-weight: 600;
          cursor: pointer;
          display: flex;
          align-items: center;
          gap: 8px;
          transition: all 0.3s;
        }

        .btn-start {
          background: #10b981;
          color: white;
        }

        .btn-start:hover:not(:disabled) {
          background: #059669;
        }

        .btn-stop {
          background: #ef4444;
          color: white;
        }

        .btn-stop:hover:not(:disabled) {
          background: #dc2626;
        }

        .btn-monitor:disabled {
          opacity: 0.5;
          cursor: not-allowed;
        }

        .spinner {
          display: inline-block;
          width: 14px;
          height: 14px;
          border: 2px solid #ffffff;
          border-top-color: transparent;
          border-radius: 50%;
          animation: spin 0.6s linear infinite;
        }

        @keyframes spin {
          to { transform: rotate(360deg); }
        }

        .error-banner {
          background: #fee;
          border: 1px solid #fcc;
          color: #c33;
          padding: 12px 15px;
          border-radius: 6px;
          margin-bottom: 20px;
          display: flex;
          justify-content: space-between;
          align-items: center;
        }

        .btn-close {
          background: none;
          border: none;
          font-size: 20px;
          color: #c33;
          cursor: pointer;
          padding: 0;
        }

        .stats-grid {
          display: grid;
          grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
          gap: 15px;
          margin-bottom: 30px;
        }

        .stat-card {
          background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
          color: white;
          padding: 20px;
          border-radius: 8px;
          box-shadow: 0 2px 8px rgba(0, 0, 0, 0.1);
        }

        .stat-label {
          font-size: 12px;
          opacity: 0.9;
          margin-bottom: 8px;
          text-transform: uppercase;
          letter-spacing: 0.5px;
        }

        .stat-value {
          font-size: 24px;
          font-weight: 700;
        }

        .status-badge {
          display: inline-block;
          padding: 4px 10px;
          border-radius: 4px;
          font-size: 12px;
          font-weight: 600;
          background: rgba(255, 255, 255, 0.2);
        }

        .status-badge.active {
          color: #10b981;
        }

        .threat-count {
          font-size: 28px !important;
        }

        .monitor-grid {
          display: grid;
          grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
          gap: 20px;
        }

        .predictions-list,
        .flows-list {
          display: flex;
          flex-direction: column;
          gap: 10px;
          max-height: 400px;
          overflow-y: auto;
          border: 1px solid #e5e7eb;
          border-radius: 6px;
          background: #f9fafb;
          padding: 15px;
        }

        .empty-message {
          text-align: center;
          color: #999;
          padding: 20px;
          font-size: 14px;
        }

        .prediction-item {
          background: white;
          border-left: 4px solid #667eea;
          padding: 12px;
          border-radius: 4px;
          font-size: 13px;
        }

        .prediction-header {
          display: flex;
          justify-content: space-between;
          align-items: center;
          margin-bottom: 8px;
        }

        .prediction-class {
          color: white;
          padding: 4px 10px;
          border-radius: 4px;
          font-size: 12px;
          font-weight: 600;
        }

        .prediction-confidence {
          color: #667eea;
          font-weight: 600;
          font-size: 12px;
        }

        .prediction-flow {
          color: #666;
          font-size: 12px;
          margin-bottom: 4px;
          word-break: break-all;
        }

        .prediction-time {
          color: #999;
          font-size: 11px;
        }

        .flow-item {
          background: white;
          border: 1px solid #e5e7eb;
          padding: 12px;
          border-radius: 4px;
          font-size: 12px;
        }

        .flow-key {
          font-weight: 600;
          color: #1f2937;
          margin-bottom: 4px;
          word-break: break-all;
        }

        .flow-detail {
          color: #666;
          font-size: 12px;
        }

        .empty-state {
          text-align: center;
          padding: 60px 20px;
          color: #999;
        }

        .empty-icon {
          font-size: 48px;
          margin-bottom: 15px;
        }

        .empty-state h3 {
          color: #666;
          font-size: 18px;
          margin-bottom: 10px;
        }

        .empty-state p {
          font-size: 14px;
        }
      `}</style>
    </div>
  )
}

export default MonitorPage
