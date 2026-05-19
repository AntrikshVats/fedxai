import { useState, useEffect, useRef } from 'react'

const FEATURES = [
  "Flow_IAT_Max", "Bwd_Packet_Length_Min", "Active_Min",
  "Init_Win_bytes_backward", "Bwd_Packets_s", "Packet_Length_Mean",
  "Fwd_Header_Length", "Fwd_IAT_Min", "Flow_Bytes_s",
  "Bwd_IAT_Total", "Max_Packet_Length", "Min_Packet_Length",
  "Flow_Packets_s", "Total_Fwd_Packets", "PSH_Flag_Count"
]

const SAMPLE_DATA = {
  DDoS: [16986, 0, 0, 229, 250.9200401, 1162.7, 72, 1982, 486241.2178, 23879, 5840, 0, 376.3800602, 3, 1],
  DoS: [82900000, 0, 969, 235, 0.07227157, 854.5714286, 220, 1, 144.1095111, 144526, 4344, 0, 0.156588402, 7, 0],
  'Port Scanning': [29, 6, 0, 0, 34482.75862, 3.333333333, 24, 0, 275862.069, 0, 6, 2, 68965.51724, 1, 1],
  'Normal Traffic': [5036429, 0, 0, 17922, 0.195249235, 2.4, 72, 85230, 2.342990816, 0, 6, 0, 0.780996939, 3, 1]
}

const API_BASE = '/api'

function PredictPage() {
  const [tab, setTab] = useState('manual')
  const [featureValues, setFeatureValues] = useState({})
  const [pasteText, setPasteText] = useState('')
  const [file, setFile] = useState(null)
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)
  const fileInputRef = useRef(null)
  const [dragOver, setDragOver] = useState(false)

  const handleFeatureChange = (name, value) => {
    setFeatureValues(prev => ({...prev, [name]: value}))
  }

  const loadSample = (type) => {
    const values = SAMPLE_DATA[type]
    const newVals = {}
    FEATURES.forEach((f, i) => { newVals[f] = values[i] })
    setFeatureValues(newVals)

    // Also set paste text
    setPasteText(values.join(', '))
  }

  const handlePredict = async () => {
    setLoading(true)
    setError(null)
    setResult(null)

    try {
      let res
      if (tab === 'manual') {
        const values = FEATURES.map(f => parseFloat(featureValues[f]) || 0)
        res = await fetch(`${API_BASE}/predict`, {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({ values })
        })
      } else if (tab === 'paste') {
        res = await fetch(`${API_BASE}/predict/text`, {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({ text: pasteText })
        })
      } else if (tab === 'file') {
        if (!file) { setError('Please select a file first'); setLoading(false); return }
        const formData = new FormData()
        formData.append('file', file)
        res = await fetch(`${API_BASE}/predict/file`, {
          method: 'POST',
          body: formData
        })
      }

      if (!res.ok) {
        const errData = await res.json()
        throw new Error(errData.detail || 'Prediction failed')
      }

      const data = await res.json()
      setResult(data)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  const handleDrop = (e) => {
    e.preventDefault()
    setDragOver(false)
    const f = e.dataTransfer.files[0]
    if (f) setFile(f)
  }

  const getClassStyle = (cls) => {
    if (!cls) return ''
    if (cls === 'DDoS') return 'class-dos'
    if (cls === 'DoS') return 'class-dos'
    if (cls === 'Port Scanning') return 'class-probe'
    return 'class-unauth'
  }

  const getFillClass = (cls) => {
    if (cls === 'DDoS') return 'fill-dos'
    if (cls === 'DoS') return 'fill-dos'
    if (cls === 'Port Scanning') return 'fill-probe'
    return 'fill-unauth'
  }

  return (
    <div className="page-container">
      {/* Hero */}
      <div className="hero">
        <h1>Network Intrusion Detection</h1>
        <p>
          Analyze network traffic using our Federated XGBoost model with SHAP-based Explainable AI.
          Enter traffic features to detect DDoS, DoS attacks, Port scans, and monitor Normal Traffic.
        </p>
        <div className="hero-badges">
          <span className="badge badge-cyan">🔬 8 Federated Clients</span>
          <span className="badge badge-purple">🧠 XGBoost</span>
          <span className="badge badge-green">📊 SHAP Explainability</span>
          <span className="badge badge-amber">📡 CICIDS2017</span>
        </div>
      </div>

      {/* Input Card */}
      <div className="card" style={{marginTop: '1.5rem'}}>
        <div className="card-header">
          <div className="icon" style={{background: 'var(--cyan-dim)', color: 'var(--cyan)'}}>⚡</div>
          Input Network Traffic Features
        </div>

        {/* Tabs */}
        <div className="tabs">
          <button className={`tab ${tab === 'manual' ? 'active' : ''}`} onClick={() => setTab('manual')}>✏️ Manual Entry</button>
          <button className={`tab ${tab === 'paste' ? 'active' : ''}`} onClick={() => setTab('paste')}>📋 Paste Values</button>
          <button className={`tab ${tab === 'file' ? 'active' : ''}`} onClick={() => setTab('file')}>📄 Upload File</button>
        </div>

        {/* Sample Data Buttons */}
        <div style={{display: 'flex', gap: '0.5rem', marginBottom: '1.25rem', flexWrap: 'wrap'}}>
          <span style={{color: 'var(--text-muted)', fontSize: '0.85rem', display: 'flex', alignItems: 'center', marginRight: '0.5rem'}}>Load sample:</span>
          <button className="btn btn-outline" style={{padding: '0.35rem 0.75rem', fontSize: '0.8rem'}} onClick={() => loadSample('DDoS')}>🔴 DDoS Attack</button>
          <button className="btn btn-outline" style={{padding: '0.35rem 0.75rem', fontSize: '0.8rem'}} onClick={() => loadSample('DoS')}>🔴 DoS Attack</button>
          <button className="btn btn-outline" style={{padding: '0.35rem 0.75rem', fontSize: '0.8rem'}} onClick={() => loadSample('Port Scanning')}>🟡 Port Scan</button>
          <button className="btn btn-outline" style={{padding: '0.35rem 0.75rem', fontSize: '0.8rem'}} onClick={() => loadSample('Normal Traffic')}>🔵 Normal Traffic</button>
        </div>

        {/* Manual Entry */}
        {tab === 'manual' && (
          <div className="feature-grid">
            {FEATURES.map(f => (
              <div className="input-group" key={f}>
                <label>{f}</label>
                <input
                  className="input-field"
                  type="number"
                  step="any"
                  placeholder="0.0"
                  value={featureValues[f] ?? ''}
                  onChange={e => handleFeatureChange(f, e.target.value)}
                />
              </div>
            ))}
          </div>
        )}

        {/* Paste */}
        {tab === 'paste' && (
          <div>
            <p style={{fontSize: '0.85rem', color: 'var(--text-muted)', marginBottom: '0.5rem'}}>
              Paste {FEATURES.length} comma-separated or space-separated values in order:
            </p>
            <p style={{fontSize: '0.75rem', color: 'var(--text-muted)', marginBottom: '1rem', fontFamily: 'var(--font-mono)', lineHeight: '1.6', wordBreak: 'break-all'}}>
              {FEATURES.join(', ')}
            </p>
            <textarea
              className="input-field"
              placeholder={`e.g. ${SAMPLE_DATA.DoS.join(', ')}`}
              value={pasteText}
              onChange={e => setPasteText(e.target.value)}
            />
          </div>
        )}

        {/* File Upload */}
        {tab === 'file' && (
          <div
            className={`file-drop ${dragOver ? 'dragover' : ''}`}
            onDragOver={e => { e.preventDefault(); setDragOver(true) }}
            onDragLeave={() => setDragOver(false)}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
          >
            <div className="icon">📄</div>
            <p>Drop a .txt file here or click to browse</p>
            <p style={{fontSize: '0.8rem', marginTop: '0.5rem'}}>File should contain {FEATURES.length} numeric values (comma or space separated)</p>
            {file && <p className="filename">✅ {file.name}</p>}
            <input ref={fileInputRef} type="file" accept=".txt,.csv" style={{display:'none'}} onChange={e => setFile(e.target.files[0])} />
          </div>
        )}

        {/* Predict Button */}
        <div style={{marginTop: '1.5rem'}}>
          <button className="btn btn-primary btn-block" onClick={handlePredict} disabled={loading}>
            {loading ? <><div className="spinner"></div> Analyzing...</> : '🔍 Analyze Traffic'}
          </button>
        </div>

        {error && <div className="error-message" style={{marginTop: '1rem'}}>⚠️ {error}</div>}
      </div>

      {/* Results */}
      {result && (
        <div className="results-container">
          {/* Prediction Header */}
          <div className="card" style={{marginBottom: '1.5rem'}}>
            <div className="prediction-header">
              <div className={`prediction-class ${getClassStyle(result.predicted_class)}`}>
                <span className="dot"></span>
                {result.predicted_class}
              </div>
              <div className="badge badge-green" style={{fontSize: '1rem', padding: '0.5rem 1.25rem'}}>
                {(result.confidence * 100).toFixed(2)}% Confidence
              </div>
            </div>

            {/* Confidence Bars */}
            <div className="section-title"><span className="icon">📊</span> Class Probabilities</div>
            {result.class_probabilities && Object.entries(result.class_probabilities).map(([cls, prob]) => (
              <div className="confidence-bar-container" key={cls}>
                <div className="confidence-label">
                  <span>{cls}</span>
                  <span style={{fontFamily: 'var(--font-mono)'}}>{(prob * 100).toFixed(2)}%</span>
                </div>
                <div className="confidence-bar">
                  <div className={`confidence-fill ${getFillClass(cls)}`} style={{width: `${prob * 100}%`}}></div>
                </div>
              </div>
            ))}
          </div>

          {/* Security Reasons */}
          <div className="card" style={{marginBottom: '1.5rem'}}>
            <div className="section-title"><span className="icon">🛡️</span> Security Analysis — Key Behavioral Indicators</div>
            <ul className="reasons-list">
              {result.reasons?.map((r, i) => (
                <li key={i}>
                  <span className="reason-icon">⚠</span>
                  {r}
                </li>
              ))}
            </ul>
          </div>

          {/* SHAP Plots */}
          {result.shap_plots && (
            <>
              {/* Waterfall Plot */}
              {result.shap_plots.waterfall && (
                <div className="card" style={{marginBottom: '1.5rem'}}>
                  <div className="section-title"><span className="icon">🌊</span> SHAP Waterfall Plot</div>
                  <p style={{fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '1rem'}}>
                    Shows how each feature contributes to the prediction, starting from the base value. Red features push the prediction higher, blue features push it lower.
                  </p>
                  <div className="shap-image-container">
                    <img src={`data:image/png;base64,${result.shap_plots.waterfall}`} alt="SHAP Waterfall" />
                  </div>
                </div>
              )}

              {/* Force Plot */}
              {result.shap_plots.force && (
                <div className="card" style={{marginBottom: '1.5rem'}}>
                  <div className="section-title"><span className="icon">📈</span> Feature Contribution Chart</div>
                  <p style={{fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '1rem'}}>
                    Horizontal bar chart showing the magnitude and direction of each feature's SHAP contribution to the predicted class.
                  </p>
                  <div className="shap-image-container">
                    <img src={`data:image/png;base64,${result.shap_plots.force}`} alt="Feature Contributions" />
                  </div>
                </div>
              )}

              {/* Top Features Table */}
              {result.shap_plots.top_features && result.shap_plots.top_features.length > 0 && (
                <div className="card" style={{marginBottom: '1.5rem'}}>
                  <div className="section-title"><span className="icon">🔬</span> Top Contributing Features (SHAP Analysis)</div>
                  <div style={{overflowX: 'auto'}}>
                    <table className="feature-table">
                      <thead>
                        <tr>
                          <th>#</th>
                          <th>Feature</th>
                          <th>Value</th>
                          <th>SHAP Contribution</th>
                          <th>Direction</th>
                        </tr>
                      </thead>
                      <tbody>
                        {result.shap_plots.top_features.map((f, i) => (
                          <tr key={i}>
                            <td>{i + 1}</td>
                            <td>{f.feature}</td>
                            <td>{f.value?.toFixed(4)}</td>
                            <td className={f.shap_value > 0 ? 'shap-positive' : 'shap-negative'}>
                              {f.shap_value > 0 ? '+' : ''}{f.shap_value?.toFixed(6)}
                            </td>
                            <td>
                              <span className={`badge ${f.shap_value > 0 ? 'badge-red' : 'badge-blue'}`} style={{fontSize: '0.75rem'}}>
                                {f.direction === 'increases' ? '↑ increases' : '↓ decreases'} attack confidence
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </>
          )}

          {/* Feature Values */}
          <div className="card">
            <div className="section-title"><span className="icon">📝</span> Input Feature Values</div>
            <div style={{overflowX: 'auto'}}>
              <table className="feature-table">
                <thead>
                  <tr><th>Feature</th><th>Value</th></tr>
                </thead>
                <tbody>
                  {result.feature_values && Object.entries(result.feature_values).map(([k, v]) => (
                    <tr key={k}><td>{k}</td><td>{v}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

export default PredictPage
