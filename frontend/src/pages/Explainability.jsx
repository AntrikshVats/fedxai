import { useEffect, useState } from 'react'
import { CLASSES, SAMPLES, STRATEGY_LABEL, api, fmt, useAction, useApi } from '../api'
import { Waterfall } from '../components/charts'
import { FeatureEditor, allFinite, toNumbers } from '../components/domain'
import { Async, Banner, Card, ClassBadge, Empty, PageHeader, Segmented, Tabs } from '../components/ui'
import { FederatedExplainabilityView } from './TrustCenter'

export default function Explainability() {
  const [tab, setTab] = useState('local')
  return (
    <>
      <PageHeader eyebrow="Detection" title="Explainable AI"
        subtitle="Explanations are computed on the exact function that produced each displayed prediction: the aggregated ensemble, with the same strategy and the same available clients." />
      <Tabs value={tab} onChange={setTab} tabs={[
        { id: 'local', label: 'Explain a flow' }, { id: 'global', label: 'Cross-client & global importance' },
        { id: 'method', label: 'Method' }, { id: 'historical', label: 'Historical figures' }]} />
      {tab === 'local' && <LocalExplanation />}
      {tab === 'global' && <FederatedExplainabilityView />}
      {tab === 'method' && <Method />}
      {tab === 'historical' && <Historical />}
    </>
  )
}

function LocalExplanation() {
  const [values, setValues] = useState([...SAMPLES.DoS])
  const [strategy, setStrategy] = useState('weighted')
  const [res, setRes] = useState(null)
  const [cls, setCls] = useState(null)
  const act = useAction(() => api.post('/api/trust/consensus', { values: toNumbers(values), strategy, client_explanations: true }))
  const run = async () => { const r = await act.run(); if (r) { setRes(r); setCls(r.predicted_class) } }
  useEffect(() => { run() }, []) // eslint-disable-line react-hooks/exhaustive-deps

  const e = res?.explanation
  const view = e && cls ? (() => {
    const c = e.all_classes[cls]
    const contributions = Object.entries(c.values).map(([feature, shap_value]) => ({ feature, shap_value, value: res.feature_values[feature] }))
      .sort((a, b) => Math.abs(b.shap_value) - Math.abs(a.shap_value))
    return { base: c.base_value, output: res.class_probabilities[cls], contributions }
  })() : null

  return (
    <div className="grid g-side-main">
      <Card title="Flow">
        <FeatureEditor values={values} onChange={setValues} compact />
        <div className="field mt-12">
          <label className="label" htmlFor="xs">Aggregation strategy</label>
          <select id="xs" className="select" value={strategy} onChange={(ev) => setStrategy(ev.target.value)}>
            {Object.entries(STRATEGY_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
        </div>
        <button className="btn btn-primary mt-16" style={{ width: '100%' }} disabled={act.pending || !allFinite(values)} onClick={run}>{act.pending ? 'Explaining…' : 'Explain'}</button>
        {act.error && <div className="mt-12"><Banner kind="error">{act.error.message}</Banner></div>}
        <div className="tiny faint mt-12">Analysis mode: no alert is recorded.</div>
      </Card>
      <div className="stack">
        {!view ? <Card><Empty title={act.pending ? 'Explaining…' : 'No explanation yet'} icon="brain" /></Card> : (
          <>
            <Card title="Ensemble explanation" subtitle={`Prediction: ${res.predicted_class} (${fmt.pct(res.confidence, 2)}) · ${STRATEGY_LABEL[res.aggregation.strategy]} over ${res.aggregation.n_active} clients`}
              actions={<Segmented value={cls} onChange={setCls} options={CLASSES.map(c => ({ value: c, label: c === res.predicted_class ? `${c} ✓` : c }))} />}>
              <div className="small muted" style={{ marginBottom: 10 }}>
                Showing contributions to the <b style={{ color: 'var(--text)' }}>{cls}</b> probability{cls !== res.predicted_class ? ' (not the predicted class)' : ''}. Base value + contributions = {fmt.pct(view.output, 2)}.
              </div>
              <Waterfall base={view.base} output={view.output} contributions={view.contributions} maxRows={12} />
              {cls === res.predicted_class && (
                <ul className="mt-12 small" style={{ paddingLeft: 18, color: 'var(--text-2)' }}>{e.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
              )}
            </Card>
            <Card title="Client-level explanations (approximation of each client, not of the ensemble)" subtitle={e.client_level.method}>
              <div className="table-wrap">
                <table className="tbl">
                  <thead><tr><th>Client</th><th>Vote</th><th>Top 3 features (log-odds, predicted class)</th></tr></thead>
                  <tbody>{e.client_level.clients.map(c => (
                    <tr key={c.client_id}><td>Client {c.client_id}</td><td><ClassBadge cls={res.client_predictions[c.client_id].predicted_class} /></td>
                      <td className="small mono">{c.top_features.slice(0, 3).map(t => `${t.feature} ${t.shap_log_odds >= 0 ? '+' : ''}${t.shap_log_odds.toFixed(2)}`).join('   ')}</td></tr>))}</tbody>
                </table>
              </div>
            </Card>
          </>
        )}
      </div>
    </div>
  )
}

function Method() {
  return (
    <div className="grid g-2">
      <Card title="Ensemble explanation (shown with every prediction)">
        <ul className="small" style={{ paddingLeft: 18, display: 'grid', gap: 8, color: 'var(--text-2)' }}>
          <li><b style={{ color: 'var(--text)' }}>What is explained:</b> the aggregated ensemble probability, computed with the same aggregation strategy and the same set of available clients as the displayed prediction.</li>
          <li><b style={{ color: 'var(--text)' }}>How:</b> SHAP PermutationExplainer (model-agnostic) with a fixed background of 40 reference flows (10 per class), 400 evaluations, fixed seed.</li>
          <li><b style={{ color: 'var(--text)' }}>Exactness:</b> additivity is exact (base value + sum of contributions = displayed probability; verified per request). The individual contributions are seeded estimates of the Shapley values.</li>
          <li><b style={{ color: 'var(--text)' }}>Why not TreeSHAP on the ensemble:</b> shap's TreeExplainer cannot produce probability-space values for these multiclass models, and averaging client log-odds SHAP values would explain a different function from the averaged probabilities.</li>
        </ul>
      </Card>
      <Card title="Client-level explanations (comparison only)">
        <ul className="small" style={{ paddingLeft: 18, display: 'grid', gap: 8, color: 'var(--text-2)' }}>
          <li>Exact TreeSHAP for each XGBoost client in raw log-odds space.</li>
          <li>Used to compare which features each client relies on (Kendall τ rank agreement) in the Trust Center.</li>
          <li>They are <b style={{ color: 'var(--text)' }}>not</b> explanations of the federated decision and are labelled as approximations wherever shown.</li>
          <li>Rule-of-thumb traffic indicators shown on the detection page are static thresholds, kept for analyst context, and are not model reasoning.</li>
        </ul>
      </Card>
    </div>
  )
}

function Historical() {
  const st = useApi('/api/visualizations')
  return (
    <Async state={st}>
      {(d) => (
        <div className="stack">
          <Banner kind="warn" title="Historical artefacts.">{d.provenance}</Banner>
          <div className="grid g-3">
            {d.visualizations.filter(v => v.available).map(v => (
              <Card key={v.name} title={v.title} subtitle={v.category}>
                <a href={v.url} target="_blank" rel="noreferrer"><img src={v.url} alt={v.title} style={{ width: '100%', borderRadius: 6, background: '#fff' }} loading="lazy" /></a>
                <div className="small muted mt-8">{v.description}</div>
              </Card>
            ))}
          </div>
        </div>
      )}
    </Async>
  )
}
