import { Fragment, useEffect, useMemo, useState } from 'react'
import { CLASSES, CLASS_COLOR, FEATURES, SAMPLES, STRATEGY_LABEL, api, fmt, useAction, useApi } from '../api'
import { BarChart, Heatmap, Meter, StackedBars, TipBody } from '../components/charts'
import { ClientVotes, ExplanationPanel, FeatureEditor, allFinite, toNumbers } from '../components/domain'
import { Async, Banner, Card, ClassBadge, Empty, Icon, PageHeader, ProbBars, Segmented, StatusBadge, Tabs } from '../components/ui'
import { ResearchInsights } from './Research'

const TABS = [
  { id: 'consensus', label: 'A · Client Consensus' },
  { id: 'health', label: 'B · Client Trust Monitoring' },
  { id: 'xai', label: 'C · Federated Explainability' },
  { id: 'playground', label: 'D · Aggregation Playground' },
  { id: 'whatif', label: 'E · What-if Simulator' },
  { id: 'insights', label: 'F · Research Insights' },
]

export default function TrustCenter() {
  const [tab, setTab] = useState('consensus')
  return (
    <>
      <PageHeader eyebrow="Federation" title="Federated Intelligence & Trust Center"
        subtitle="How far can the federated decision be trusted? Inspect how the eight clients vote, how they diverge, whether they agree on why, and how robust the aggregate is to failing or corrupted clients." />
      <Tabs tabs={TABS} value={tab} onChange={setTab} />
      {tab === 'consensus' && <Consensus />}
      {tab === 'health' && <ClientHealth />}
      {tab === 'xai' && <FederatedExplainabilityView />}
      {tab === 'playground' && <Playground />}
      {tab === 'whatif' && <WhatIf />}
      {tab === 'insights' && <ResearchInsights compact />}
    </>
  )
}

const ANALYSIS_NOTE = 'Analysis mode: runs the real federated pipeline; no alert is recorded.'

/* ============================================================ A. consensus */
function Consensus() {
  const [values, setValues] = useState([...SAMPLES['Port Scanning']])
  const [res, setRes] = useState(null)
  const act = useAction(() => api.post('/api/trust/consensus', { values: toNumbers(values), client_explanations: true }))
  const run = async () => { const r = await act.run(); if (r) setRes(r) }
  useEffect(() => { run() }, []) // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div className="grid g-side-main">
      <Card title="Flow under analysis">
        <FeatureEditor values={values} onChange={setValues} compact />
        <button className="btn btn-primary mt-16" style={{ width: '100%' }} disabled={act.pending || !allFinite(values)} onClick={run}>
          {act.pending ? 'Running…' : 'Analyse consensus'}
        </button>
        {act.error && <div className="mt-12"><Banner kind="error">{act.error.message}</Banner></div>}
        <div className="tiny faint mt-12">{ANALYSIS_NOTE}</div>
      </Card>
      <div className="stack">
        {!res ? <Card><Empty title={act.pending ? 'Running…' : 'No result'} /></Card> : (
          <>
            <div className="grid g-3">
              <div className="card stat"><div className="stat-label">Ensemble decision</div><div className="row mt-8"><ClassBadge cls={res.predicted_class} /><span className="num">{fmt.pct(res.confidence, 2)}</span></div></div>
              <div className="card stat"><div className="stat-label">Client agreement</div><div className="stat-value">{fmt.pct(res.aggregation.client_agreement, 0)}</div><div className="stat-meta">{res.aggregation.n_active - res.aggregation.dissenting_clients.length}/{res.aggregation.n_active} clients vote with the ensemble</div></div>
              <div className="card stat"><div className="stat-label">Dissenting clients</div><div className="stat-value" style={{ color: res.aggregation.dissenting_clients.length ? 'var(--amber)' : undefined }}>{res.aggregation.dissenting_clients.length ? res.aggregation.dissenting_clients.join(', ') : 'None'}</div></div>
            </div>
            <Card title="Client votes"><ClientVotes clients={res.client_predictions} ensembleClass={res.predicted_class} /></Card>
            <Card title="Per-client class probabilities" subtitle="Each bar is one client's full probability vector; the final row is the ensemble">
              <StackedBars normalize keys={CLASSES} colors={CLASS_COLOR} labelWidth={90} format={(v) => fmt.pct(v, 2)}
                rows={[...res.client_predictions.map(c => ({ label: `Client ${c.client_id}`, values: c.probabilities })),
                  { label: 'Ensemble', values: res.class_probabilities }]} />
            </Card>
            <Card title="Do clients agree on why?" subtitle={res.explanation?.client_level?.method}>
              <ClientShapHeatmap expl={res.explanation} />
            </Card>
          </>
        )}
      </div>
    </div>
  )
}

function ClientShapHeatmap({ expl }) {
  if (!expl?.client_level) return null
  const top = expl.contributions.slice(0, 8).map(c => c.feature)
  const vals = expl.client_level.clients.map(c => top.map(f => c.values[f]))
  const m = Math.max(...vals.flat().map(Math.abs), 1e-9)
  return (
    <>
      <Heatmap rows={expl.client_level.clients.map(c => `Client ${c.client_id}`)} cols={top.map((_, i) => `F${i + 1}`)}
        values={vals.map(r => r.map(Math.abs))} domain={[0, m]} format={(v) => v.toFixed(2)} cell={46}
        title={(r, c) => `${r} · ${top[Number(c.slice(1)) - 1]}`} />
      <div className="tiny faint mt-8">|SHAP| in log-odds for the predicted class. Columns: {top.map((f, i) => `F${i + 1} ${f}`).join(' · ')} (ordered by ensemble importance).</div>
    </>
  )
}

/* ============================================================ B. client health */
function ClientHealth() {
  const st = useApi('/api/trust/clients')
  const [ds, setDs] = useState('attack_examples')
  return (
    <Async state={st} label="Measuring clients on reference data…">
      {(d) => (
        <div className="stack">
          <Banner kind="info">{d.note} Status “attention” means at least one documented rule below fired; it is not a score.</Banner>
          <div className="row-between">
            <Segmented value={ds} onChange={setDs} options={Object.keys(d.datasets).map(k => ({ value: k, label: k }))} />
            <button className="btn btn-sm" onClick={() => st.reload()}><Icon name="refresh" size={14} />Re-measure</button>
          </div>
          <div className="small muted">{d.datasets[ds].description} ({d.datasets[ds].n_rows} rows)</div>
          <Card title="Client indicators" bodyClass="table-wrap">
            <table className="tbl">
              <thead><tr><th>Client</th><th>Status</th><th>Integrity</th><th className="num">Weight</th><th className="num">Latency</th><th className="num">Accuracy</th><th className="num">Macro-F1</th><th className="num">Agreement</th><th className="num">JS divergence</th><th className="num">LOO ΔF1</th><th className="num">ECE</th></tr></thead>
              <tbody>{d.clients.map(c => { const e = c.evidence[ds]; return (
                <tr key={c.client_id}>
                  <td><b>Client {c.client_id}</b></td>
                  <td><StatusBadge status={c.status} /></td>
                  <td>{c.integrity_checks_passed ? <span className="badge badge-good">verified</span> : <span className="badge badge-critical">failed</span>}</td>
                  <td className="num">{c.weight.toFixed(4)}</td>
                  <td className="num">{c.latency_ms_single_flow.toFixed(2)} ms</td>
                  <td className="num">{fmt.pct(e.accuracy)}</td>
                  <td className="num">{e.macro_f1.toFixed(3)}</td>
                  <td className="num"><Meter value={e.agreement_with_ensemble} width={50} /> {fmt.pct(e.agreement_with_ensemble)}</td>
                  <td className="num">{e.mean_js_divergence.toExponential(2)}</td>
                  <td className="num">{e.loo_delta_macro_f1 >= 0 ? '+' : ''}{e.loo_delta_macro_f1.toFixed(4)}</td>
                  <td className="num">{e.ece.toFixed(3)}</td>
                </tr>) })}</tbody>
            </table>
          </Card>
          <div className="grid g-2">
            <Card title="Agreement with ensemble" subtitle={ds}>
              <BarChart labelWidth={70} max={1} format={(v) => fmt.pct(v)} data={d.clients.map(c => ({ label: `Client ${c.client_id}`, value: c.evidence[ds].agreement_with_ensemble }))} />
            </Card>
            <Card title="Health rules" subtitle="Thresholds applied to the measured indicators">
              <dl className="kv">{Object.entries(d.flag_rules).map(([k, v]) => <Fragment key={k}><dt className="mono">{k}</dt><dd>{v}</dd></Fragment>)}</dl>
              <div className="divider" />
              {d.clients.filter(c => c.flags.length).length === 0 ? <div className="small muted">No rule fired for any client.</div> :
                d.clients.filter(c => c.flags.length).map(c => (
                  <div key={c.client_id} className="small">Client {c.client_id}: {c.flags.map(f => `${f.flag}${f.dataset ? ` (${f.dataset}: ${fmt.num(f.value, 4)})` : ''}`).join(', ')}</div>))}
            </Card>
          </div>
        </div>
      )}
    </Async>
  )
}

/* ============================================================ C. federated explainability */
export function FederatedExplainabilityView() {
  const st = useApi('/api/trust/explainability')
  const [space, setSpace] = useState('shap')
  return (
    <Async state={st} label="Loading explanation consistency…">
      {(d) => {
        const rc = space === 'shap' ? d.shap_rank_consistency : d.gain_rank_consistency
        const n = rc.kendall_tau_matrix.length
        return (
          <div className="stack">
            <Banner kind="info">
              Client-level explanations of the {n} frozen production clients ({d.shap_space}; data: {d.explanation_data}). They explain individual clients, not the ensemble, and are used to test whether clients rely on the same features.
            </Banner>
            <div className="row-between">
              <Segmented value={space} onChange={setSpace} options={[{ value: 'shap', label: 'SHAP importance' }, { value: 'gain', label: 'XGBoost gain importance' }]} />
            </div>
            <div className="grid g-4">
              <div className="card stat"><div className="stat-label">Mean Kendall τ (pairwise)</div><div className="stat-value">{rc.mean_kendall_tau.toFixed(3)}</div><div className="stat-meta">1 = identical feature rankings</div></div>
              <div className="card stat"><div className="stat-label">Minimum pairwise τ</div><div className="stat-value">{rc.min_kendall_tau.toFixed(3)}</div></div>
              <div className="card stat span-2"><div className="stat-label">In every client's top 5</div><div className="row mt-8">{rc.top5_overlap_all_clients.map(f => <span className="badge badge-info" key={f}>{f}</span>)}</div></div>
            </div>
            <div className="grid g-2">
              <Card title="Consensus feature ranking" subtitle="Mean importance across clients; tooltip shows each feature's rank range">
                <BarChart labelWidth={170} format={(v) => fmt.sig(v)} data={rc.consensus_ranking.map(r => ({ ...r, label: r.feature, value: r.mean_importance }))}
                  tooltip={(r) => <TipBody title={r.feature} rows={[['Mean importance', fmt.sig(r.mean_importance)], ['Rank range', `${r.rank_min}–${r.rank_max}`], ['Coeff. of variation', r.importance_cv.toFixed(3)]]} />} />
              </Card>
              <Card title="Pairwise rank agreement (Kendall τ-b)">
                <Heatmap rows={[...Array(n).keys()].map(i => `C${i}`)} cols={[...Array(n).keys()].map(i => `C${i}`)}
                  values={rc.kendall_tau_matrix} domain={[Math.min(0.8, rc.min_kendall_tau), 1]} format={(v) => v.toFixed(2)} cell={40} labelWidth={40}
                  title={(r, c) => `${r} vs ${c}`} />
              </Card>
            </div>
            <Card title="Per-class ranking consistency" subtitle="Kendall τ of per-class mean |SHAP| rankings across clients">
              <table className="tbl">
                <thead><tr><th>Class</th><th className="num">Mean τ</th><th className="num">Min τ</th><th>Top features (consensus)</th></tr></thead>
                <tbody>{Object.entries(d.per_class_shap_rank_consistency).map(([cls, r]) => (
                  <tr key={cls}><td><ClassBadge cls={cls} /></td><td className="num">{r.mean_kendall_tau?.toFixed(3)}</td><td className="num">{r.min_kendall_tau?.toFixed(3)}</td>
                    <td className="small">{r.consensus_ranking.slice(0, 4).map(x => x.feature).join(' · ')}</td></tr>))}</tbody>
              </table>
            </Card>
            <Banner kind="warn" title="Interpretation caveat.">
              High agreement here is expected: the production clients were trained on IID shares of the same data. Init_Win_bytes_backward dominating is consistent with a known CICIDS2017 artefact (TCP window values acting as a capture-environment fingerprint), so it should not be read as a causal attack signature.
            </Banner>
          </div>
        )
      }}
    </Async>
  )
}

/* ============================================================ D. aggregation playground */
function Playground() {
  const [values, setValues] = useState([...SAMPLES.DDoS])
  const [active, setActive] = useState([0, 1, 2, 3, 4, 5, 6, 7])
  const [strategy, setStrategy] = useState('weighted')
  const [res, setRes] = useState(null)
  const act = useAction(() => api.post('/api/trust/consensus', { values: toNumbers(values), strategy, active_clients: active, explain: false }))
  const run = async () => { const r = await act.run(); if (r) setRes(r) }
  useEffect(() => { if (active.length && allFinite(values)) run() }, [active, strategy]) // eslint-disable-line react-hooks/exhaustive-deps
  const toggle = (id) => setActive(a => a.includes(id) ? (a.length > 1 ? a.filter(x => x !== id) : a) : [...a, id].sort())

  return (
    <div className="stack">
      <Banner kind="sim" title="Simulation.">Client availability here is a what-if on the frozen production models; it does not change live monitoring or recorded alerts.</Banner>
      <div className="grid g-side-main">
        <Card title="Flow">
          <FeatureEditor values={values} onChange={setValues} compact />
          <button className="btn btn-primary mt-16" style={{ width: '100%' }} disabled={act.pending || !allFinite(values)} onClick={run}>Re-run</button>
          {act.error && <div className="mt-12"><Banner kind="error">{act.error.message}</Banner></div>}
        </Card>
        <div className="stack">
          <Card title="Available clients" subtitle="Click a client to drop it from or restore it to aggregation (at least one must remain)"
            actions={<button className="btn btn-sm" onClick={() => setActive([0, 1, 2, 3, 4, 5, 6, 7])}>All available</button>}>
            {res ? <ClientVotes clients={res.client_predictions} ensembleClass={res.predicted_class} onToggle={toggle} /> : <Empty title="Running…" />}
          </Card>
          {res && (
            <Card title="Strategies side by side" subtitle={`${active.length} of 8 clients available`}
              actions={<Segmented value={strategy} onChange={setStrategy} options={Object.entries(STRATEGY_LABEL).map(([value, label]) => ({ value, label }))} />}>
              <div className="grid g-2">
                {Object.entries(res.strategy_comparison).map(([s, r]) => (
                  <div key={s} className="card inset" style={{ padding: 12, borderColor: s === strategy ? 'var(--cyan)' : undefined }}>
                    <div className="row-between"><b>{STRATEGY_LABEL[s]}</b><span className="row" style={{ gap: 6 }}><ClassBadge cls={r.predicted_class} /><span className="num small">{fmt.pct(r.confidence, 2)}</span></span></div>
                    <div className="tiny faint mt-8" style={{ minHeight: 32 }}>{r.description}</div>
                    <div className="mt-8"><ProbBars probs={r.class_probabilities} order={CLASSES} highlight={r.predicted_class} /></div>
                  </div>
                ))}
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  )
}

/* ============================================================ E. what-if */
function WhatIf() {
  const [preset, setPreset] = useState('Normal Traffic')
  const [baseline, setBaseline] = useState([...SAMPLES['Normal Traffic']])
  const [modified, setModified] = useState(() => { const v = [...SAMPLES['Normal Traffic']]; v[3] = 235; return v })
  const [res, setRes] = useState(null)
  const act = useAction(() => api.post('/api/trust/what-if', { baseline: toNumbers(baseline), modified: toNumbers(modified) }))
  const run = async () => { const r = await act.run(); if (r) setRes(r) }
  const load = (c) => { setPreset(c); setBaseline([...SAMPLES[c]]); setModified([...SAMPLES[c]]); setRes(null) }
  const changed = useMemo(() => FEATURES.filter((_, i) => Number(baseline[i]) !== Number(modified[i])), [baseline, modified])

  return (
    <div className="stack">
      <Banner kind="sim" title="Simulation.">Hypothetical feature vectors are scored by the real pipeline. Nothing here is network traffic and no alert is recorded.</Banner>
      <div className="grid g-side-main">
        <Card title="Modify features" subtitle="Changed fields are highlighted; the baseline is the selected reference flow"
          actions={<select className="select" style={{ width: 170 }} value={preset} onChange={(e) => load(e.target.value)} aria-label="Baseline flow">{CLASSES.map(c => <option key={c}>{c}</option>)}</select>}>
          <FeatureEditor values={modified} onChange={setModified} baseline={baseline} compact />
          <div className="row mt-16">
            <button className="btn btn-primary" disabled={act.pending || !allFinite(modified)} onClick={run}>{act.pending ? 'Scoring…' : `Compare (${changed.length} changed)`}</button>
            <button className="btn" onClick={() => setModified([...baseline])}>Reset</button>
          </div>
          {act.error && <div className="mt-12"><Banner kind="error">{act.error.message}</Banner></div>}
        </Card>
        <div className="stack">
          {!res ? <Card><Empty title="Change one or more features and compare" icon="beaker">Example preloaded: the Normal reference flow with Init_Win_bytes_backward set to 235 (the TCP window value seen in DoS samples).</Empty></Card> : (
            <>
              <div className="grid g-2">
                {[['Baseline', res.baseline], ['Modified', res.modified]].map(([t, p]) => (
                  <Card key={t} title={t} actions={<span className={`badge badge-${p.risk.severity === 'none' ? 'good' : p.risk.severity}`}>risk {p.risk.score}</span>}>
                    <div className="row"><ClassBadge cls={p.predicted_class} /><span className="num">{fmt.pct(p.confidence, 2)}</span><span className="small muted">agreement {fmt.pct(p.aggregation.client_agreement, 0)}</span></div>
                    <div className="mt-12"><ProbBars probs={p.class_probabilities} order={CLASSES} highlight={p.predicted_class} /></div>
                  </Card>
                ))}
              </div>
              <Card title="Impact" subtitle={`Changed: ${res.changed_features.join(', ') || 'nothing'}`}>
                <div className="grid g-3">
                  <div><div className="small muted">Risk change</div><div style={{ fontSize: 22, fontWeight: 700, color: res.risk_delta > 0 ? 'var(--red)' : res.risk_delta < 0 ? 'var(--emerald)' : undefined }}>{res.risk_delta > 0 ? '+' : ''}{res.risk_delta.toFixed(1)}</div></div>
                  <div><div className="small muted">Clients that changed vote</div><div style={{ fontSize: 22, fontWeight: 700 }}>{res.clients_changed_vote.length} / 8</div></div>
                  <div><div className="small muted">Decision</div><div style={{ fontSize: 15, fontWeight: 600, marginTop: 6 }}>{res.baseline.predicted_class} → {res.modified.predicted_class}</div></div>
                </div>
                <div className="hr-label mt-16">Probability change by class</div>
                <table className="tbl"><tbody>{CLASSES.map(c => (
                  <tr key={c}><td><ClassBadge cls={c} /></td><td className="num">{fmt.pct(res.baseline.class_probabilities[c], 2)}</td><td className="num">→ {fmt.pct(res.modified.class_probabilities[c], 2)}</td>
                    <td className="num" style={{ color: res.probability_delta[c] > 0.001 ? 'var(--text)' : 'var(--text-3)' }}>{res.probability_delta[c] >= 0 ? '+' : ''}{(res.probability_delta[c] * 100).toFixed(2)} pp</td></tr>))}</tbody></table>
              </Card>
              <Card title="Explanation of the modified flow"><ExplanationPanel explanation={res.modified.explanation} maxRows={8} /></Card>
              <Card title="Client votes after modification"><ClientVotes clients={res.modified.client_predictions} ensembleClass={res.modified.predicted_class} /></Card>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
