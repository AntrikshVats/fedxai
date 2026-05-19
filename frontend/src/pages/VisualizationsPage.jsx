import { useState, useEffect } from 'react'

const API_BASE = '/api'

function VisualizationsPage() {
  const [visualizations, setVisualizations] = useState([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    fetch(`${API_BASE}/visualizations`)
      .then(res => res.json())
      .then(data => {
        setVisualizations(data.visualizations || [])
        setLoading(false)
      })
      .catch(() => {
        // Use fallback data if API not available
        setVisualizations(FALLBACK_VIZ)
        setLoading(false)
      })
  }, [])

  // Group by category
  const categories = {}
  visualizations.forEach(v => {
    if (!categories[v.category]) categories[v.category] = []
    categories[v.category].push(v)
  })

  const categoryOrder = ['Data Distribution', 'Feature Analysis', 'Model Analysis', 'Dimensionality Reduction', 'Explainability (XAI)']

  return (
    <div className="page-container">
      <div className="hero">
        <h1>Model Visualizations</h1>
        <p>
          Explore the pre-training analysis, model performance metrics, and SHAP explainability
          visualizations generated during the federated XGBoost training pipeline.
        </p>
      </div>

      {loading ? (
        <div className="loading-overlay">
          <div className="spinner"></div>
          <p>Loading visualizations...</p>
        </div>
      ) : (
        categoryOrder.map(cat => {
          const items = categories[cat]
          if (!items || items.length === 0) return null
          return (
            <div key={cat}>
              <h2 className="category-header">{cat}</h2>
              <div className="viz-grid">
                {items.map(viz => (
                  <div className="viz-card" key={viz.name}>
                    {viz.available ? (
                      <div className="viz-card-image">
                        <img src={viz.url} alt={viz.title} loading="lazy" />
                      </div>
                    ) : (
                      <div className="viz-placeholder">
                        📊 Image will appear after saving from Kaggle notebook
                      </div>
                    )}
                    <div className="viz-card-body">
                      <h3>{viz.title}</h3>
                      <p className="description">{viz.description}</p>
                      <div className="inference">
                        <strong>💡 Inference: </strong>{viz.inference}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )
        })
      )}
    </div>
  )
}

// Fallback data if API isn't running
const FALLBACK_VIZ = [
  { name: "class_distribution_bar", title: "Class Distribution (Bar Chart)", description: "Bar chart showing the count of samples in each class.", inference: "The dataset is heavily imbalanced with Normal Traffic being the dominant class.", category: "Data Distribution", filename: "class_distribution_bar.png", available: false, url: "" },
  { name: "class_distribution_pie", title: "Traffic Distribution (Pie Chart)", description: "Pie chart visualizing the proportion of each traffic type in the dataset.", inference: "Normal Traffic accounts for the majority of all traffic.", category: "Data Distribution", filename: "class_distribution_pie.png", available: false, url: "" },
  { name: "feature_histograms", title: "Feature Distributions (Histograms)", description: "Histograms of the first 9 features showing the distribution of values across the dataset.", inference: "Most features exhibit highly skewed distributions with long right tails, indicating extreme values typical of network attack traffic.", category: "Feature Analysis", filename: "feature_histograms.png", available: false, url: "" },
  { name: "feature_boxplots", title: "Feature Boxplots", description: "Box plots for all features showing median, quartiles, and outliers.", inference: "Significant outliers are present in most features, particularly in flow-related metrics. These outliers often correspond to attack traffic.", category: "Feature Analysis", filename: "feature_boxplots.png", available: false, url: "" },
  { name: "correlation_matrix", title: "Feature Correlation Matrix", description: "Heatmap showing pairwise correlation between all features.", inference: "Several feature pairs show very high correlation (>0.95). 12 highly correlated features were removed to reduce multicollinearity.", category: "Feature Analysis", filename: "correlation_matrix.png", available: false, url: "" },
  { name: "feature_importance", title: "Top Feature Importance (Federated Avg)", description: "Average feature importance across all 8 federated XGBoost clients.", inference: "Bwd_Packet_Length_Min and Packet_Length_Mean are top important features.", category: "Model Analysis", filename: "feature_importance.png", available: false, url: "" },
  { name: "confusion_matrix", title: "Confusion Matrix", description: "Matrix showing correct and incorrect predictions across all four classes.", inference: "The model achieves very high accuracy across all classes.", category: "Model Analysis", filename: "confusion_matrix.png", available: false, url: "" },
  { name: "pca_visualization", title: "PCA 2D Visualization", description: "Principal Component Analysis reducing features to 2 dimensions.", inference: "PCA reveals somewhat separable clusters for classes.", category: "Dimensionality Reduction", filename: "pca_visualization.png", available: false, url: "" },
  { name: "tsne_visualization", title: "t-SNE 2D Visualization", description: "t-SNE dimensionality reduction showing non-linear class separability.", inference: "t-SNE reveals well-defined clusters for each attack type, confirming strong discriminative power of selected features.", category: "Dimensionality Reduction", filename: "tsne_visualization.png", available: false, url: "" },
  { name: "shap_summary", title: "SHAP Summary Plot", description: "Global SHAP analysis showing feature impact across all predictions.", inference: "SHAP confirms Bwd_Packet_Length_Min as one of the most impactful features globally.", category: "Explainability (XAI)", filename: "shap_summary.png", available: false, url: "" },
  { name: "shap_waterfall", title: "SHAP Waterfall Plot (Sample)", description: "Waterfall diagram decomposing a single prediction by feature contributions.", inference: "The waterfall plot shows how each feature pushes the output from the base rate. Red increases, blue decreases the score.", category: "Explainability (XAI)", filename: "shap_waterfall.png", available: false, url: "" },
  { name: "class_shap_dos", title: "Class-wise SHAP: DoS & DDoS", description: "SHAP summary for DoS & DDoS class predictions.", inference: "For DoS attacks, high Flow_Bytes_s and Flow_Packets_s are the strongest indicators.", category: "Explainability (XAI)", filename: "class_shap_dos.png", available: false, url: "" },
  { name: "class_shap_probe", title: "Class-wise SHAP: Port Scanning", description: "SHAP summary for Port Scanning predictions.", inference: "Port Scanning attacks are identified by low Bwd_Packet_Length_Min.", category: "Explainability (XAI)", filename: "class_shap_probe.png", available: false, url: "" },
  { name: "class_shap_unauth", title: "Class-wise SHAP: Normal Traffic", description: "SHAP summary for Normal Traffic predictions.", inference: "Normal Traffic is characterized by moderate flow rates.", category: "Explainability (XAI)", filename: "class_shap_unauth.png", available: false, url: "" }
]

export default VisualizationsPage
