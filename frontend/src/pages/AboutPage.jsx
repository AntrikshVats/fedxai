function AboutPage() {
  return (
    <div className="page-container">
      <div className="hero">
        <h1>About FedXAI-IDS</h1>
        <p>
          Federated Explainable AI-based Intrusion Detection System built on the CICIDS2017 dataset
          using XGBoost with SHAP explainability.
        </p>
      </div>

      <div className="about-content">
        {/* Stats */}
        <div className="stats-grid">
          <div className="stat-card">
            <div className="stat-value">8</div>
            <div className="stat-label">Federated Clients</div>
          </div>
          <div className="stat-card">
            <div className="stat-value">4</div>
            <div className="stat-label">Classes</div>
          </div>
          <div className="stat-card">
            <div className="stat-value">15</div>
            <div className="stat-label">Features</div>
          </div>
          <div className="stat-card">
            <div className="stat-value">2.5M+</div>
            <div className="stat-label">Training Samples</div>
          </div>
          <div className="stat-card">
            <div className="stat-value">99%+</div>
            <div className="stat-label">Accuracy</div>
          </div>
          <div className="stat-card">
            <div className="stat-value">SHAP</div>
            <div className="stat-label">XAI Method</div>
          </div>
        </div>

        {/* Project Overview */}
        <h2>🔬 Project Overview</h2>
        <p>
          FedXAI-IDS is a <strong>Federated Learning-based Intrusion Detection System</strong> that
          combines the power of XGBoost gradient boosting with SHAP (SHapley Additive exPlanations)
          for transparent and explainable network traffic classification.
        </p>
        <p>
          The system simulates a federated learning scenario where 8 independent clients train
          local XGBoost models on partitions of the CICIDS2017 dataset. Predictions are made by
          aggregating the outputs of all client models using performance-weighted averaging.
        </p>

        {/* Dataset */}
        <h2>📡 Dataset — CICIDS2017</h2>
        <p>
          The <strong>CICIDS2017</strong> (Canadian Institute for Cybersecurity Intrusion Detection
          System 2017) dataset is one of the most comprehensive and realistic network intrusion
          detection datasets available. It contains labeled network flows covering both benign
          traffic and the most up-to-date common attacks.
        </p>
        <div className="card" style={{marginTop: '1rem'}}>
          <ul>
            <li><strong>Original size:</strong> 2,520,751 samples × 53 features</li>
            <li><strong>After preprocessing:</strong> 2,516,660 samples (Malware class removed)</li>
            <li><strong>Source:</strong> University of New Brunswick (UNB), Canada</li>
            <li><strong>Kaggle dataset:</strong> ericanacletoribeiro/cicids2017-cleaned-and-preprocessed</li>
          </ul>
        </div>

        {/* Attack Classes */}
        <h2>🎯 Traffic Classes</h2>
        <div className="stats-grid" style={{gridTemplateColumns: 'repeat(3, 1fr)'}}>
          <div className="card" style={{borderLeft: '3px solid var(--red)'}}>
            <h3 style={{color: 'var(--red)', marginBottom: '0.5rem'}}>🔴 DDoS & DoS</h3>
            <p style={{fontSize: '0.85rem', color: 'var(--text-secondary)'}}>
              Denial of Service attacks designed to overwhelm systems and disrupt availability.
            </p>
          </div>
          <div className="card" style={{borderLeft: '3px solid var(--amber)'}}>
            <h3 style={{color: 'var(--amber)', marginBottom: '0.5rem'}}>🟡 Port Scanning</h3>
            <p style={{fontSize: '0.85rem', color: 'var(--text-secondary)'}}>
              Scanning and reconnaissance attacks used by attackers to map network topology and discover vulnerabilities.
            </p>
          </div>
          <div className="card" style={{borderLeft: '3px solid var(--blue)'}}>
            <h3 style={{color: 'var(--blue)', marginBottom: '0.5rem'}}>🔵 Normal Traffic</h3>
            <p style={{fontSize: '0.85rem', color: 'var(--text-secondary)'}}>
              Legitimate network activity representing typical baseline behavior.
            </p>
          </div>
        </div>

        {/* Features */}
        <h2>📋 Selected Features (Top 15)</h2>
        <p>From the original 52 features, the following 15 were selected based on feature importance analysis:</p>
        <div className="card" style={{marginTop: '1rem'}}>
          <ul>
            <li><strong>Flow_IAT_Max</strong> — Maximum inter-arrival time between flows</li>
            <li><strong>Bwd_Packet_Length_Min</strong> — Minimum backward packet length</li>
            <li><strong>Active_Min</strong> — Minimum active time</li>
            <li><strong>Init_Win_bytes_backward</strong> — Initial TCP window size (backward)</li>
            <li><strong>Bwd_Packets_s</strong> — Backward packets per second</li>
            <li><strong>Packet_Length_Mean</strong> — Mean packet length</li>
            <li><strong>Fwd_Header_Length</strong> — Forward header length</li>
            <li><strong>Fwd_IAT_Min</strong> — Minimum forward inter-arrival time</li>
            <li><strong>Flow_Bytes_s</strong> — Flow bytes per second</li>
            <li><strong>Bwd_IAT_Total</strong> — Total backward inter-arrival time</li>
            <li><strong>Max_Packet_Length</strong> — Maximum packet length</li>
            <li><strong>Min_Packet_Length</strong> — Minimum packet length</li>
            <li><strong>Flow_Packets_s</strong> — Flow packets per second</li>
            <li><strong>Total_Fwd_Packets</strong> — Total forward packets</li>
            <li><strong>PSH_Flag_Count</strong> — Push flag count</li>
          </ul>
        </div>

        {/* Architecture */}
        <h2>🏗️ Model Architecture</h2>
        <p>The federated learning pipeline consists of the following stages:</p>
        <div className="card" style={{marginTop: '1rem'}}>
          <ul>
            <li><strong>Data Partitioning:</strong> Training data is split across 8 federated clients</li>
            <li><strong>Local Training:</strong> Each client trains an XGBoost model (300 trees, max_depth=8, lr=0.08)</li>
            <li><strong>Resampling:</strong> Under-sampling majority class and over-sampling minority classes</li>
            <li><strong>Weighted Aggregation:</strong> Client predictions are aggregated using F1-score × dataset-size weights</li>
            <li><strong>Explainability:</strong> SHAP TreeExplainer provides feature-level explanations</li>
          </ul>
        </div>

        {/* XAI */}
        <h2>🧠 Explainability (XAI) Components</h2>
        <p>This system includes comprehensive explainability features:</p>
        <div className="card" style={{marginTop: '1rem'}}>
          <ul>
            <li><strong>SHAP Waterfall Plots:</strong> Per-sample feature contribution breakdown</li>
            <li><strong>SHAP Summary Plots:</strong> Global feature importance and impact distributions</li>
            <li><strong>Class-wise SHAP Analysis:</strong> Separate SHAP analysis for each attack class</li>
            <li><strong>Feature Contribution Charts:</strong> Visual bar charts showing SHAP value magnitude</li>
            <li><strong>Human-Readable Reports:</strong> Natural language explanations of attack indicators</li>
            <li><strong>Security Incident Reports:</strong> Combined prediction, confidence, and behavioral analysis</li>
            <li><strong>Client Feature Importance:</strong> Per-client model importance comparison</li>
          </ul>
        </div>

        {/* Tech Stack */}
        <h2>🛠️ Technology Stack</h2>
        <div className="stats-grid" style={{gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))'}}>
          {[
            { label: 'ML Framework', value: 'XGBoost' },
            { label: 'Explainability', value: 'SHAP' },
            { label: 'Backend', value: 'FastAPI' },
            { label: 'Frontend', value: 'React' },
            { label: 'Build Tool', value: 'Vite' },
            { label: 'Dataset', value: 'CICIDS2017' },
          ].map(t => (
            <div className="stat-card" key={t.label}>
              <div className="stat-value" style={{fontSize: '1.25rem'}}>{t.value}</div>
              <div className="stat-label">{t.label}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

export default AboutPage
