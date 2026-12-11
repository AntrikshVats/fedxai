import { useState } from 'react'
import { Link } from 'react-router-dom'
import { fmt, useApi } from '../api'
import { BarChart, ColumnChart, TipBody } from '../components/charts'
import { Async, Banner, Card, ClassBadge, Empty, Icon, PageHeader, Segmented } from '../components/ui'

const STATUS = { stable: 'badge-good', moderate: 'badge-medium', significant: 'badge-critical' }
const STATUS_ICON = { stable: 'check', moderate: 'flag', significant: 'alert' }

export default function ModelHealth() {
  const [reference, setReference] = useState('attack_examples')
  const [windowN, setWindowN] = useState(500)
  const [inputs, setInputs] = useState('all')
  const st = useApi(`/api/observatory/drift?reference=${reference}&window=${windowN}&inputs=${inputs}`, { interval: 15000 })
  const [feat, setFeat] = useState(null)

  return (
    <>
      <PageHeader eyebrow="Research" title="Model Health & Drift Observatory"
        subtitle="Compares the inputs and predictions of recently scored events with a reference distribution, and tracks client availability, divergence and latency."
        actions={<button className="btn" onClick={() => st.reload()}><Icon name="refresh" size={14} />Recompute</button>} />
      <div className="row" style={{ marginBottom: 16 }}>
        <span className="small muted">Reference</span>
        <Segmented value={reference} onChange={setReference} options={[{ value: 'attack_examples', label: 'attack_examples (40, CICIDS-style)' }, { value: 'local_dataset', label: 'local_dataset (1,778)' }]} />
        <span className="small muted">Window</span>
        <Segmented value={windowN} onChange={setWindowN} options={[100, 500, 2000].map(v => ({ value: v, label: `last ${v}` }))} />
        <span className="small muted">Inputs</span>
        <Segmented value={inputs} onChange={setInputs} options={[{ value: 'all', label: 'All' }, { value: 'genuine', label: 'Genuine' }, { value: 'simulated', label: 'Simulated' }]} />
      </div>
      <Async state={st} label="Computing drift statistics…">
        {(d) => (
          <div className="stack">
            <Context d={d} />
            {!d.sufficient ? (
              <Card><Empty title={`Not enough scored events (${d.window.n_events} of at least ${d.min_events})`} icon="activity">
                Events are logged when flows are scored by Threat Detection, Live Monitoring (agent or replay) or the <Link to="/lab">Attack Scenario Lab</Link>.
                {d.window.inputs === 'genuine' && d.observation_counts?.recent_simulated > 0 ? ` ${d.observation_counts.recent_simulated} simulated events are excluded by the "Genuine" filter.` : ' Score more events, or change the input filter.'}
              </Empty></Card>
            ) : <Report d={d} feat={feat} setFeat={setFeat} />}
          </div>
        )}
      </Async>
    </>
  )
}

function Context({ d }) {
  const ss = d.sample_size || {}
  const tone = { insufficient: 'badge-critical', low: 'badge-medium', adequate: 'badge-good' }[ss.status] || ''
  const c = d.observation_counts || {}
  return (
    <div className="grid g-4">
      <div className="card stat"><div className="stat-label">Reference dataset</div><div className="stat-value" style={{ fontSize: 20 }}>{d.reference.n_rows} rows</div><div className="stat-meta">{d.reference.dataset}</div></div>
      <div className="card stat"><div className="stat-label">Observations in analysis</div><div className="stat-value" style={{ fontSize: 20 }}>{ss.n ?? d.window.n_events}</div>
        <div className="stat-meta"><span className={`badge ${tone}`}>{ss.status}</span> min {ss.minimum}, recommended ≥ {ss.recommended}</div></div>
      <div className="card stat"><div className="stat-label">Recent events by origin</div><div className="stat-value" style={{ fontSize: 20 }}>{c.recent_genuine ?? 0} genuine</div>
        <div className="stat-meta">{c.recent_simulated ?? 0} simulated · filter: {d.window.inputs}</div></div>
      <div className="card stat"><div className="stat-label">Thresholds</div><div className="stat-value" style={{ fontSize: 15, marginTop: 8 }}>PSI &lt; {d.thresholds.psi_moderate} stable · &gt; {d.thresholds.psi_significant} significant</div>
        <div className="stat-meta" title={d.methodology ? Object.values(d.methodology).join(' ') : ''}>{d.methodology?.feature_drift}</div></div>
    </div>
  )
}

function Report({ d, feat, setFeat }) {
  const sel = d.features.find(f => f.feature === feat) || d.features[0]
  return (
    <div className="stack">
      <Banner kind="info" title="How to read this.">{d.interpretation} PSI: &lt; 0.10 stable, 0.10–0.25 moderate, &gt; 0.25 significant.{d.small_reference_note ? ` ${d.small_reference_note}` : ''}</Banner>
      {d.simulated_share > 0 && <Banner kind="sim">{fmt.pct(d.simulated_share, 0)} of the events in this window came from simulated inputs ({Object.entries(d.sources).map(([k, v]) => `${k}: ${v}`).join(', ')}).</Banner>}
      {d.warnings.map(w => <Banner key={w} kind="warn" title="Warning.">{w}</Banner>)}
      <div className="grid g-5">
        <div className="card stat"><div className="stat-label">Events analysed</div><div className="stat-value">{d.window.n_events}</div><div className="stat-meta">{fmt.time(d.time_range.from)} →</div></div>
        <div className="card stat"><div className="stat-label">Features drifting</div><div className="stat-value" style={{ color: d.summary.significant ? 'var(--red)' : undefined }}>{d.summary.significant}</div><div className="stat-meta">{d.summary.moderate} moderate · {d.summary.stable} stable</div></div>
        <div className="card stat"><div className="stat-label">Prediction-mix PSI</div><div className="stat-value">{d.summary.prediction_psi.toFixed(2)}</div><div className="stat-meta">vs reference predictions</div></div>
        <div className="card stat"><div className="stat-label">Mean client agreement</div><div className="stat-value">{fmt.pct(d.clients.mean_agreement, 1)}</div><div className="stat-meta">{fmt.pct(d.clients.share_events_with_dissent, 1)} of events with dissent</div></div>
        <div className="card stat"><div className="stat-label">Latency p50 / p95</div><div className="stat-value" style={{ fontSize: 20 }}>{d.latency.prediction_ms.p50.toFixed(1)} / {d.latency.prediction_ms.p95.toFixed(1)} ms</div>
          <div className="stat-meta">explanation {d.latency.explanation_ms.n ? `${d.latency.explanation_ms.p50.toFixed(0)} ms p50 (${fmt.pct(d.latency.explained_share, 0)} explained at ingest)` : 'none computed at ingest'}</div></div>
      </div>
      <div className="grid g-main-side">
        <Card title="Feature drift" subtitle="Click a feature to compare its distribution" bodyClass="table-wrap">
          <table className="tbl">
            <thead><tr><th>Feature</th><th>Status</th><th className="num">PSI</th><th className="num">KS stat (p)</th><th className="num">Ref median</th><th className="num">Current median</th></tr></thead>
            <tbody>{d.features.map(f => (
              <tr key={f.feature} className={`clickable ${sel.feature === f.feature ? 'selected' : ''}`} onClick={() => setFeat(f.feature)}>
                <td className="mono small">{f.feature}</td>
                <td><span className={`badge ${STATUS[f.status]}`}><Icon name={STATUS_ICON[f.status]} size={12} />{f.status}</span></td>
                <td className="num">{f.psi.toFixed(3)}</td>
                <td className="num small">{f.ks_statistic.toFixed(2)} ({f.ks_pvalue < 0.001 ? '<0.001' : f.ks_pvalue.toFixed(3)})</td>
                <td className="num small">{fmt.sig(f.reference_median)}</td>
                <td className="num small">{fmt.sig(f.current_median)}</td>
              </tr>))}</tbody>
          </table>
        </Card>
        <Card title={sel.feature} subtitle={`Share of rows per reference-quantile bin (${sel.n_bins_effective} bins) · PSI ${sel.psi.toFixed(3)}`}>
          <PairedBars bins={sel.histogram.bins} a={sel.histogram.reference} b={sel.histogram.current} />
        </Card>
      </div>
      <div className="grid g-3">
        <Card title="Predicted class mix" subtitle="Current window vs reference">
          <PairedBars bins={d.prediction_distribution.map(p => p.class)} a={d.prediction_distribution.map(p => p.reference_predicted)} b={d.prediction_distribution.map(p => p.current)} labelWidth={110}
            render={(lbl) => <ClassBadge cls={lbl} />} />
        </Card>
        <Card title="Client availability" subtitle="Share of events in which each client voted">
          <BarChart labelWidth={70} max={1} format={(v) => fmt.pct(v, 0)} data={d.clients.availability.map((v, i) => ({ label: `Client ${i}`, value: v }))} />
        </Card>
        <Card title="Client divergence">
          <dl className="kv small">
            <dt>Mean agreement</dt><dd className="num">{fmt.pct(d.clients.mean_agreement, 2)}</dd>
            <dt>Lowest agreement</dt><dd className="num">{fmt.pct(d.clients.min_agreement, 0)}</dd>
            <dt>Mean JS divergence</dt><dd className="num">{d.clients.mean_js_divergence?.toExponential(2)}</dd>
            <dt>Events with dissent</dt><dd className="num">{fmt.pct(d.clients.share_events_with_dissent, 1)}</dd>
          </dl>
          <div className="tiny faint mt-12">Divergence is measured between each available client and the ensemble on every scored event.</div>
        </Card>
      </div>
      <Card title="Scored events per minute" subtitle="UTC; tooltip shows the predicted class mix and mean client agreement">
        <ColumnChart data={d.timeline.map(t => ({ label: t.bucket.slice(11, 16), value: t.count, t }))}
          tooltip={(x) => <TipBody title={`${x.label} UTC`} rows={[['Events', x.value], ['Mean agreement', fmt.pct(x.t.mean_agreement, 1)], ...Object.entries(x.t.classes)]} />} />
      </Card>
    </div>
  )
}

function PairedBars({ bins, a, b, labelWidth = 150, render }) {
  const mx = Math.max(...a, ...b, 0.01)
  return (
    <div>
      <div className="legend" style={{ marginBottom: 8 }}><span><i style={{ background: 'var(--text-3)' }} />Reference</span><span><i style={{ background: 'var(--cyan)' }} />Current window</span></div>
      <div className="stack" style={{ gap: 6 }}>
        {bins.map((bin, i) => (
          <div key={bin} style={{ display: 'grid', gridTemplateColumns: `${labelWidth}px 1fr 56px`, gap: 8, alignItems: 'center' }} title={`${bin}: reference ${fmt.pct(a[i], 1)}, current ${fmt.pct(b[i], 1)}`}>
            <span className="tiny muted ellipsis">{render ? render(bin) : bin}</span>
            <div style={{ display: 'grid', gap: 2 }}>
              <div style={{ height: 6, width: `${(a[i] / mx) * 100}%`, background: 'var(--text-3)', borderRadius: '0 3px 3px 0', minWidth: a[i] > 0 ? 2 : 0 }} />
              <div style={{ height: 6, width: `${(b[i] / mx) * 100}%`, background: 'var(--cyan)', borderRadius: '0 3px 3px 0', minWidth: b[i] > 0 ? 2 : 0 }} />
            </div>
            <span className="tiny num right">{fmt.pct(b[i], 0)}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

