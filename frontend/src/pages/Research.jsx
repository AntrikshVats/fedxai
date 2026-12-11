import { useState } from 'react'
import { STRATEGY_LABEL, fmt, useApi } from '../api'
import { BarChart, LineChart } from '../components/charts'
import { Async, Banner, Card, DownloadLink, PageHeader, Segmented, Tabs } from '../components/ui'

// Strategy identity colours: validated categorical slots in fixed order.
const S_COLOR = { weighted: '#338ced', uniform: '#e76624', median: '#9887ef', trimmed_mean: '#e24d8b' }
const PARTS = ['iid', 'dirichlet_a1.0', 'dirichlet_a0.5', 'dirichlet_a0.1']
const PART_LABEL = { iid: 'IID', 'dirichlet_a1.0': 'Dir α=1.0', 'dirichlet_a0.5': 'Dir α=0.5', 'dirichlet_a0.1': 'Dir α=0.1' }
const HET_METRICS = {
  macro_f1: 'Macro-F1 (4-class)', accuracy: 'Accuracy (4-class)', balanced_accuracy: 'Balanced accuracy',
  mcc: 'MCC', 'family_3class.macro_f1': 'Macro-F1 (DoS family merged)', ece: 'Expected calibration error',
  'disagreement.mean_client_agreement': 'Mean client agreement',
  'disagreement.auroc_disagreement_flags_error': 'AUROC: disagreement flags errors',
}

const pick = (rows, f) => rows.filter(f)

export default function Research() {
  return (
    <>
      <PageHeader eyebrow="Research" title="Research & Experiments"
        subtitle="Reproducible experiments on federated behaviour. Every number below is read from files written by backend/scripts/run_experiments.py." />
      <ResearchInsights />
    </>
  )
}

export function ResearchInsights({ compact = false }) {
  const st = useApi('/api/research/summary')
  const files = useApi('/api/research/files')
  const [tab, setTab] = useState('heterogeneity')
  return (
    <Async state={st} label="Loading experiment results…">
      {({ summary: s, config: cfg, dataset_validation: dv }) => (
        <div className="stack">
          <Banner kind="warn" title="Scope of these results.">
            Experimental clients were trained on the local 1,778-row dataset, in which 77% of rows are generated from the sniffer's feature templates and DoS/DDoS rows share one template (4-class accuracy ceiling {fmt.pct(dv?.label_noise_accuracy_ceiling_4class?.value)}). The results describe relative federated behaviour (heterogeneity, robustness, disagreement), <b>not</b> intrusion-detection performance, and are separate from the production models.
          </Banner>
          <Tabs value={tab} onChange={setTab} tabs={[
            { id: 'heterogeneity', label: 'IID vs Non-IID' }, { id: 'poisoning', label: 'Poisoning robustness' },
            { id: 'dropout', label: 'Client dropout' }, { id: 'trust', label: 'Disagreement as trust signal' },
            { id: 'production', label: 'Production models' },
            ...(compact ? [] : [{ id: 'data', label: 'Dataset validation' }, { id: 'method', label: 'Method & downloads' }])]} />
          {tab === 'heterogeneity' && <Heterogeneity s={s} />}
          {tab === 'poisoning' && <Poisoning s={s} />}
          {tab === 'dropout' && <Dropout s={s} />}
          {tab === 'trust' && <TrustSignal s={s} />}
          {tab === 'production' && <Production s={s} />}
          {tab === 'data' && <DatasetValidation dv={dv} />}
          {tab === 'method' && <Method cfg={cfg} s={s} files={files.data?.files || []} />}
          <div className="tiny faint">Seeds: {s.seeds.join(', ')} · results generated {new Date(s.generated_unix * 1000).toLocaleString()} · runtime {s.runtime_seconds.toFixed(1)} s · mean ± std across seeds</div>
        </div>
      )}
    </Async>
  )
}

function seriesFrom(rows, xKey, xs, metric) {
  const present = new Set(rows.map(r => r.strategy))
  const strategies = Object.keys(S_COLOR).filter(x => present.has(x)) // fixed identity order
  return strategies.map(st => ({
    name: STRATEGY_LABEL[st] || st, color: S_COLOR[st],
    points: xs.map(x => { const r = rows.find(q => q.strategy === st && q[xKey] === x); return { y: r?.[metric]?.mean ?? null, err: r?.[metric]?.std ?? 0 } }),
  })).filter(s => s.points.every(p => p.y != null))
}

function Heterogeneity({ s }) {
  const [metric, setMetric] = useState('macro_f1')
  const series = seriesFrom(s.heterogeneity, 'partition', PARTS, metric)
  const central = s.baselines.find(b => b.partition === 'centralised')
  return (
    <div className="stack">
      <Card title="Aggregation strategy under increasing label skew" subtitle="8 experimental clients; Dirichlet α lower = more heterogeneous; band = ± 1 std over seeds"
        actions={<select className="select" style={{ width: 260 }} value={metric} onChange={(e) => setMetric(e.target.value)} aria-label="Metric">
          {Object.entries(HET_METRICS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>}>
        <LineChart categories={PARTS.map(p => PART_LABEL[p])} series={series} bands format={(v) => v.toFixed(3)} height={260} />
      </Card>
      <div className="grid g-2">
        <Card title="Baselines" subtitle="Same hyperparameters; macro-F1 (4-class)">
          <BarChart labelWidth={170} max={1} format={(v) => v.toFixed(3)} data={[
            { label: 'Centralised (all data)', value: central?.macro_f1.mean ?? 0, color: 'var(--text-2)' },
            ...PARTS.map(p => ({ label: `Local only · ${PART_LABEL[p]}`, value: s.baselines.find(b => b.partition === p && b.strategy === 'local_only_mean')?.macro_f1.mean ?? 0 })),
          ]} />
          <div className="tiny faint mt-8">Local only = mean of the 8 clients evaluated individually (no federation).</div>
        </Card>
        <Card title="Observations (from these results)">
          <ul className="small" style={{ paddingLeft: 18, color: 'var(--text-2)', display: 'grid', gap: 6 }}>
            <li>Federating clearly helps under strong skew: at α=0.1 single clients average macro-F1 {s.baselines.find(b => b.partition === 'dirichlet_a0.1')?.macro_f1.mean.toFixed(3)}, while uniform soft voting reaches {s.heterogeneity.find(r => r.partition === 'dirichlet_a0.1' && r.strategy === 'uniform')?.macro_f1.mean.toFixed(3)}.</li>
            <li>Size-weighted voting is the weakest and least stable strategy at α=0.1 (macro-F1 {s.heterogeneity.find(r => r.partition === 'dirichlet_a0.1' && r.strategy === 'weighted')?.macro_f1.mean.toFixed(3)} ± {s.heterogeneity.find(r => r.partition === 'dirichlet_a0.1' && r.strategy === 'weighted')?.macro_f1.std.toFixed(3)}): large clients that lack classes dominate.</li>
            <li>Client agreement falls from {fmt.pct(s.heterogeneity.find(r => r.partition === 'iid' && r.strategy === 'uniform')?.['disagreement.mean_client_agreement'].mean)} (IID) to {fmt.pct(s.heterogeneity.find(r => r.partition === 'dirichlet_a0.1' && r.strategy === 'uniform')?.['disagreement.mean_client_agreement'].mean)} (α=0.1), so disagreement tracks heterogeneity.</li>
            <li>With DoS and DDoS merged, IID to α=0.5 reach 1.000; most remaining 4-class error is the DoS/DDoS label ambiguity, not federation.</li>
          </ul>
        </Card>
      </div>
    </div>
  )
}

function Poisoning({ s }) {
  const [metric, setMetric] = useState('attack_detection.attack_recall')
  const xs = [0, 1, 2, 3]
  const series = seriesFrom(s.poisoning, 'malicious_clients', xs, metric)
  return (
    <div className="stack">
      <Card title="Label-flip poisoning" subtitle="k of 8 IID clients relabel every training flow as Normal Traffic (evasion-oriented poisoning)"
        actions={<Segmented value={metric} onChange={setMetric} options={[{ value: 'attack_detection.attack_recall', label: 'Attack recall' }, { value: 'macro_f1', label: 'Macro-F1' }, { value: 'accuracy', label: 'Accuracy' }]} />}>
        <LineChart categories={xs.map(k => `${k} malicious`)} series={series} bands format={(v) => v.toFixed(3)} height={260} />
      </Card>
      <Banner kind="info">
        Up to 2 malicious clients, every strategy keeps attack recall at {s.poisoning.find(r => r.malicious_clients === 2 && r.strategy === 'uniform')?.['attack_detection.attack_recall'].mean.toFixed(2)}. At 3 of 8, mean-based voting drops to {s.poisoning.find(r => r.malicious_clients === 3 && r.strategy === 'uniform')?.['attack_detection.attack_recall'].mean.toFixed(2)} and the trimmed mean (k=1) to {s.poisoning.find(r => r.malicious_clients === 3 && r.strategy === 'trimmed_mean')?.['attack_detection.attack_recall'].mean.toFixed(2)}, while the coordinate-wise median stays at {s.poisoning.find(r => r.malicious_clients === 3 && r.strategy === 'median')?.['attack_detection.attack_recall'].mean.toFixed(2)}, consistent with its breakdown point (a strict minority of corrupted clients).
      </Banner>
    </div>
  )
}

function Dropout({ s }) {
  const [part, setPart] = useState('dirichlet_a0.5')
  const [metric, setMetric] = useState('macro_f1_mean')
  const rates = [0, 0.25, 0.5, 0.75]
  const rows = s.dropout.filter(r => r.partition === part)
  const series = seriesFrom(rows, 'dropout_rate', rates, metric)
  return (
    <div className="stack">
      <Card title="Random client dropout" subtitle="Each client independently unavailable with the given probability (≥ 1 always available); trials per seed as configured"
        actions={<div className="row">
          <Segmented value={part} onChange={setPart} options={[{ value: 'iid', label: 'IID' }, { value: 'dirichlet_a0.5', label: 'Dir α=0.5' }]} />
          <Segmented value={metric} onChange={setMetric} options={[{ value: 'macro_f1_mean', label: 'Mean macro-F1' }, { value: 'macro_f1_min', label: 'Worst-case macro-F1' }, { value: 'mean_active_clients', label: 'Active clients' }]} />
        </div>}>
        <LineChart categories={rates.map(r => `${r * 100}% dropout`)} series={series} bands format={(v) => v.toFixed(3)} height={260} />
      </Card>
      <Banner kind="info">Under IID, dropout barely matters because clients are near-interchangeable. Under α=0.5 skew, worst-case macro-F1 falls sharply as clients drop out, because the surviving clients may lack whole classes. Availability matters more when data is heterogeneous.</Banner>
    </div>
  )
}

function TrustSignal({ s }) {
  const rows = s.heterogeneity.filter(r => r.strategy === 'uniform')
  return (
    <div className="stack">
      <Card title="Does client disagreement flag ensemble errors?" subtitle="AUROC of a per-flow score for predicting that the ensemble is wrong (0.5 = no signal). Uniform voting.">
        <table className="tbl">
          <thead><tr><th>Partition</th><th className="num">Ensemble error rate</th><th className="num">AUROC disagreement (1 − agreement + JSD)</th><th className="num">AUROC low confidence (1 − max p)</th><th className="num">Mean agreement</th></tr></thead>
          <tbody>{PARTS.map(p => { const r = rows.find(x => x.partition === p); if (!r) return null; return (
            <tr key={p}><td>{PART_LABEL[p]}</td><td className="num">{fmt.pct(1 - r.accuracy.mean)}</td>
              <td className="num">{r['disagreement.auroc_disagreement_flags_error'].mean.toFixed(3)} ± {r['disagreement.auroc_disagreement_flags_error'].std.toFixed(3)}</td>
              <td className="num">{r['disagreement.auroc_low_confidence_flags_error'].mean.toFixed(3)} ± {r['disagreement.auroc_low_confidence_flags_error'].std.toFixed(3)}</td>
              <td className="num">{fmt.pct(r['disagreement.mean_client_agreement'].mean)}</td></tr>) })}</tbody>
        </table>
      </Card>
      <Banner kind="warn" title="Limitations.">
        Most errors on this dataset come from the DoS/DDoS template ambiguity, so the AUROCs measure how well disagreement locates <i>that</i> ambiguity. Disagreement and low confidence carry similar signal here (AUROC ≈ 0.75 for IID to α=0.5); neither is reliable under extreme skew (α=0.1). Treat disagreement as a triage cue (it raises the alert's <span className="mono">needs_review</span> flag), not as a calibrated trust score.
      </Banner>
    </div>
  )
}

function Production({ s }) {
  const [ds, setDs] = useState('attack_examples')
  const rows = s.production_robustness.filter(r => r.dataset === ds)
  const xs = [0, 1, 2, 3, 4]
  const series = Object.keys(S_COLOR).map(st => ({ name: STRATEGY_LABEL[st], color: S_COLOR[st], points: xs.map(k => ({ y: rows.find(r => r.strategy === st && r.corrupted_clients === k)?.attack_recall ?? 0 })) }))
  const pe = s.production_explainability, lat = s.latency
  return (
    <div className="stack">
      <Banner kind="sim" title="Simulated corruption.">The first k frozen production clients are made to report 100% Normal Traffic at inference time. No production model is altered or retrained.</Banner>
      <Card title="Frozen production ensemble with corrupted client outputs" subtitle="Attack recall (any attack predicted as an attack)"
        actions={<Segmented value={ds} onChange={setDs} options={[{ value: 'attack_examples', label: 'attack_examples (40)' }, { value: 'local_dataset', label: 'local_dataset (1,778)' }]} />}>
        <LineChart categories={xs.map(k => `${k} corrupted`)} series={series} yDomain={[0, 1]} format={(v) => v.toFixed(2)} height={240} />
        <div className="tiny faint mt-8">At 4 of 8 (no honest majority), every rule fails. “Weighted” partially survives only because the stored weights are not exactly equal, which breaks the 4–4 tie.</div>
      </Card>
      <div className="grid g-3">
        <div className="card stat"><div className="stat-label">SHAP rank agreement (mean τ)</div><div className="stat-value">{pe.shap_mean_kendall_tau.toFixed(3)}</div><div className="stat-meta">min τ {pe.shap_min_kendall_tau.toFixed(3)}</div></div>
        <div className="card stat"><div className="stat-label">Ensemble latency (1 flow)</div><div className="stat-value">{lat.production_ensemble_single_flow.median_ms.toFixed(2)} ms</div><div className="stat-meta">p95 {lat.production_ensemble_single_flow.p95_ms.toFixed(2)} ms · {lat.hardware}</div></div>
        <div className="card stat"><div className="stat-label">Ensemble SHAP (1 flow)</div><div className="stat-value">{lat.ensemble_shap_single_flow.median_ms.toFixed(0)} ms</div><div className="stat-meta">batch scoring {lat.production_ensemble_batch_1778_flows.per_flow_ms.toFixed(3)} ms/flow</div></div>
      </div>
    </div>
  )
}

function DatasetValidation({ dv }) {
  if (!dv) return <Banner kind="warn">dataset_validation.json not found. Run backend/scripts/validate_local_dataset.py.</Banner>
  return (
    <div className="stack">
      <div className="grid g-4">
        <div className="card stat"><div className="stat-label">Rows</div><div className="stat-value">{dv.n_rows}</div><div className="stat-meta">{dv.duplicates.unique_rows_after_dedup} unique</div></div>
        <div className="card stat"><div className="stat-label">Exact duplicates</div><div className="stat-value">{dv.duplicates.exact_duplicate_rows}</div><div className="stat-meta">all Normal; no label conflicts</div></div>
        <div className="card stat"><div className="stat-label">Template-generated rows</div><div className="stat-value" style={{ color: 'var(--amber)' }}>77%</div><div className="stat-meta">DoS, DDoS, PortScan</div></div>
        <div className="card stat"><div className="stat-label">4-class accuracy ceiling</div><div className="stat-value">{fmt.pct(dv.label_noise_accuracy_ceiling_4class.value)}</div><div className="stat-meta">DoS ≡ DDoS distribution</div></div>
      </div>
      <div className="grid g-2">
        <Card title="Findings"><ul className="small" style={{ paddingLeft: 18, display: 'grid', gap: 6, color: 'var(--text-2)' }}>{dv.findings.map((f, i) => <li key={i}>{f}</li>)}</ul></Card>
        <Card title="Class distribution & capture structure">
          <BarChart labelWidth={90} data={Object.entries(dv.class_distribution).map(([k, v]) => ({ label: k, value: v }))} />
          <div className="small muted mt-12">{dv.capture_structure.interpretation}</div>
        </Card>
      </div>
      <Card title="Is training justified?">
        <dl className="kv">
          <dt>For performance claims</dt><dd><span className="badge badge-critical">No</span></dd>
          <dt>For controlled heterogeneity experiments</dt><dd><span className="badge badge-good">Yes, with caveats</span></dd>
          <dt>Reasoning</dt><dd className="small">{dv.training_justified.reasoning}</dd>
        </dl>
      </Card>
    </div>
  )
}

function Method({ cfg, s, files }) {
  return (
    <div className="grid g-2">
      <Card title="Experimental protocol">
        <dl className="kv small">
          <dt>Data</dt><dd>{cfg.dataset.source}: {cfg.dataset.rows_raw} rows → {cfg.dataset.rows_after_dedup} after exact-duplicate removal</dd>
          <dt>Split</dt><dd>{cfg.dataset.split}; train {cfg.dataset.train_rows} / test {cfg.dataset.test_rows}</dd>
          <dt>Clients</dt><dd>{cfg.n_clients} clients; partitions: {cfg.partitions.join(', ')}</dd>
          <dt>Model</dt><dd className="mono">{Object.entries(cfg.client_hyperparameters).filter(([k]) => k !== 'note').map(([k, v]) => `${k}=${v}`).join(', ')}</dd>
          <dt>Tuning</dt><dd>{cfg.client_hyperparameters.note}</dd>
          <dt>Preprocessing</dt><dd>{cfg.preprocessing}</dd>
          <dt>Aggregation</dt><dd>{cfg.aggregation_note}</dd>
          <dt>Seeds</dt><dd>{cfg.seeds.join(', ')}</dd>
          <dt>Environment</dt><dd className="mono">{Object.entries(cfg.versions).map(([k, v]) => `${k} ${v}`).join(' · ')}</dd>
          <dt>Commit</dt><dd className="mono">{cfg.git_commit || '—'}</dd>
        </dl>
      </Card>
      <Card title="Result files" subtitle="Raw JSON/CSV written by the runner">
        <table className="tbl"><tbody>{files.map(f => (
          <tr key={f.name}><td className="mono small">{f.name}</td><td className="num small muted">{(f.bytes / 1024).toFixed(1)} KB</td><td className="right"><DownloadLink href={f.url}>Download</DownloadLink></td></tr>))}</tbody></table>
        <div className="tiny faint mt-12">Reproduce: <span className="mono">cd backend && ./venv/bin/python scripts/run_experiments.py</span></div>
      </Card>
    </div>
  )
}

